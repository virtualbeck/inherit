package discover

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"

	"github.com/virtualbeck/inherit/model"
)

func TestUntaggedResolvesListedARNsAndSkipsFailedListers(t *testing.T) {
	listers := []lister{
		{APIs: []string{"a"}, List: func(context.Context, aws.Config, scope) ([]string, error) {
			return []string{"arn:aws:lambda:us-east-1:111111111111:function:never-tagged", "not-an-arn"}, nil
		}},
		{APIs: []string{"a"}, List: func(context.Context, aws.Config, scope) ([]string, error) {
			return []string{"arn:aws:s3:::partial-page"}, errors.New("AccessDenied")
		}},
		{APIs: []string{"a"}, List: func(context.Context, aws.Config, scope) ([]string, error) {
			return []string{"arn:aws:s3:::never-tagged-bucket"}, nil
		}},
	}

	got, errs := untagged(context.Background(), aws.Config{}, scope{Region: "us-east-1", Partition: "aws", Account: "111111111111"}, listers)

	if len(errs) != 1 {
		t.Fatalf("want 1 lister error, got %v", errs)
	}
	want := map[string][3]string{
		"arn:aws:lambda:us-east-1:111111111111:function:never-tagged": {"lambda", "function", "never-tagged"},
		"arn:aws:s3:::never-tagged-bucket":                            {"s3", "", "never-tagged-bucket"},
	}
	if len(got) != len(want) {
		t.Fatalf("want %d resources, got %+v", len(want), got)
	}
	for _, r := range got {
		w, ok := want[r.ARN]
		if !ok || r.Service != w[0] || r.Type != w[1] || r.ID != w[2] {
			t.Errorf("%s: service %q type %q id %q, want %v", r.ARN, r.Service, r.Type, r.ID, w)
		}
	}
}

func TestAddNewKeepsTheTaggedCopyOfAListedResource(t *testing.T) {
	const fn = "arn:aws:lambda:us-east-1:111111111111:function:tagged"
	byARN := map[string]model.Resource{fn: {ARN: fn, Tags: map[string]string{"Team": "x"}}}

	addNew(byARN, []model.Resource{
		{ARN: fn},
		{ARN: "arn:aws:lambda:us-east-1:111111111111:function:untagged"},
	})

	if len(byARN) != 2 {
		t.Fatalf("want 2 resources, got %d", len(byARN))
	}
	if byARN[fn].Tags["Team"] != "x" {
		t.Errorf("tagged copy replaced by the listed one: %+v", byARN[fn])
	}
}

func TestDefaultVPCsAndSecurityGroupsAreLeftToTheGapFiller(t *testing.T) {
	s := scope{Region: "us-east-1", Partition: "aws", Account: "111111111111"}

	vpcs := vpcARNs(s, []ec2types.Vpc{
		{VpcId: aws.String("vpc-default"), IsDefault: aws.Bool(true)},
		{VpcId: aws.String("vpc-app"), IsDefault: aws.Bool(false)},
	})
	groups := securityGroupARNs(s, []ec2types.SecurityGroup{
		{GroupId: aws.String("sg-default"), GroupName: aws.String("default")},
		{GroupId: aws.String("sg-app"), GroupName: aws.String("app")},
	})

	if len(vpcs) != 1 || vpcs[0] != "arn:aws:ec2:us-east-1:111111111111:vpc/vpc-app" {
		t.Errorf("vpcs: %v", vpcs)
	}
	if len(groups) != 1 || groups[0] != "arn:aws:ec2:us-east-1:111111111111:security-group/sg-app" {
		t.Errorf("security groups: %v", groups)
	}
}

func TestCloudControlIdentifiersBecomeTheTaggingAPIARNs(t *testing.T) {
	s := scope{Region: "us-west-2", Partition: "aws", Account: "111111111111"}
	want := map[string][2]string{
		"AWS::DynamoDB::Table":          {"orders", "arn:aws:dynamodb:us-west-2:111111111111:table/orders"},
		"AWS::CloudFront::Distribution": {"E2EXAMPLE12345", "arn:aws:cloudfront::111111111111:distribution/E2EXAMPLE12345"},
		"AWS::EC2::EIP":                 {"203.0.113.10|eipalloc-0123456789abcdef0", "arn:aws:ec2:us-west-2:111111111111:elastic-ip/eipalloc-0123456789abcdef0"},
		"AWS::EC2::RouteTable":          {"rtb-0123456789abcdef0", "arn:aws:ec2:us-west-2:111111111111:route-table/rtb-0123456789abcdef0"},
		"AWS::Logs::LogGroup":           {"/aws/lambda/fn", "arn:aws:logs:us-west-2:111111111111:log-group:/aws/lambda/fn"},
		"AWS::Cognito::UserPool":        {"us-west-2_EXAMPLE01", "arn:aws:cognito-idp:us-west-2:111111111111:userpool/us-west-2_EXAMPLE01"},
		"AWS::ElasticLoadBalancingV2::TargetGroup": {
			"arn:aws:elasticloadbalancing:us-west-2:111111111111:targetgroup/tg/0123456789abcdef",
			"arn:aws:elasticloadbalancing:us-west-2:111111111111:targetgroup/tg/0123456789abcdef",
		},
		"AWS::Events::Rule":                    {"arn:aws:events:us-west-2:111111111111:rule/r", "arn:aws:events:us-west-2:111111111111:rule/r"},
		"AWS::CloudFormation::Stack":           {"arn:aws:cloudformation:us-west-2:111111111111:stack/s/1", "arn:aws:cloudformation:us-west-2:111111111111:stack/s/1"},
		"AWS::CertificateManager::Certificate": {"arn:aws:acm:us-west-2:111111111111:certificate/c", "arn:aws:acm:us-west-2:111111111111:certificate/c"},
		"AWS::Backup::BackupPlan":              {"plan-0001", "arn:aws:backup:us-west-2:111111111111:backup-plan:plan-0001"},
		"AWS::SSM::Parameter":                  {"/app/config", "arn:aws:ssm:us-west-2:111111111111:parameter/app/config"},
		"AWS::KMS::Key":                        {"1234abcd", "arn:aws:kms:us-west-2:111111111111:key/1234abcd"},
		"AWS::SQS::Queue":                      {"https://sqs.us-west-2.amazonaws.com/111111111111/orders", "arn:aws:sqs:us-west-2:111111111111:orders"},
		"AWS::Kinesis::Stream":                 {"events", "arn:aws:kinesis:us-west-2:111111111111:stream/events"},
		"AWS::Route53::HostedZone":             {"Z0EXAMPLE0000000000", "arn:aws:route53:::hostedzone/Z0EXAMPLE0000000000"},
	}
	for _, ct := range cloudControlTypes {
		w, ok := want[ct.TypeName]
		if !ok {
			t.Errorf("%s: no expected ARN in this test", ct.TypeName)
			continue
		}
		if got := ct.ARN(s, w[0]); got != w[1] {
			t.Errorf("%s: got %s, want %s", ct.TypeName, got, w[1])
		}
	}
}

func TestGlobalTypesAreListedOnceFromTheirHomeRegion(t *testing.T) {
	for _, ct := range cloudControlTypes {
		global := ct.TypeName == "AWS::CloudFront::Distribution" || ct.TypeName == "AWS::Route53::HostedZone"
		if (ct.HomeRegion != "") != global {
			t.Errorf("%s: HomeRegion %q", ct.TypeName, ct.HomeRegion)
		}
	}
	if g, r := len(cloudControlListers(true)), len(cloudControlListers(false)); g+r != len(cloudControlTypes) || g != 2 {
		t.Errorf("listers: %d global + %d regional, %d types", g, r, len(cloudControlTypes))
	}
}

func TestListersSharingAnAPINeverRunAtOnce(t *testing.T) {
	var active, peak atomic.Int32
	track := func(context.Context, aws.Config, scope) ([]string, error) {
		n := active.Add(1)
		for {
			p := peak.Load()
			if n <= p || peak.CompareAndSwap(p, n) {
				break
			}
		}
		time.Sleep(20 * time.Millisecond)
		active.Add(-1)
		return nil, nil
	}
	listers := []lister{
		{APIs: []string{"ec2"}, List: track},
		{APIs: []string{"cloudcontrol", "ec2"}, List: track},
		{APIs: []string{"ec2"}, List: track},
	}

	untagged(context.Background(), aws.Config{}, scope{}, listers)

	if peak.Load() != 1 {
		t.Errorf("listers sharing ec2 overlapped: peak %d", peak.Load())
	}
}

func TestListersOnDifferentAPIsRunAtOnce(t *testing.T) {
	var arrived sync.WaitGroup
	arrived.Add(2)
	meet := func(context.Context, aws.Config, scope) ([]string, error) {
		arrived.Done()
		done := make(chan struct{})
		go func() { arrived.Wait(); close(done) }()
		select {
		case <-done:
			return nil, nil
		case <-time.After(2 * time.Second):
			return nil, errors.New("ran alone")
		}
	}
	listers := []lister{{APIs: []string{"lambda"}, List: meet}, {APIs: []string{"rds"}, List: meet}}

	_, errs := untagged(context.Background(), aws.Config{}, scope{}, listers)

	if len(errs) != 0 {
		t.Errorf("listers on different APIs ran one after another: %v", errs)
	}
}

func TestEveryListerNamesTheAPIsItCalls(t *testing.T) {
	for i, l := range append(append([]lister{}, regionalListers...), globalListers...) {
		if len(l.APIs) == 0 {
			t.Errorf("lister %d names no API", i)
		}
	}
	for _, ct := range cloudControlTypes {
		if ct.API == "" {
			t.Errorf("%s: no underlying API", ct.TypeName)
		}
	}
}
