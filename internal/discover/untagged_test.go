package discover

import (
	"context"
	"errors"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"

	"github.com/virtualbeck/inherit/model"
)

func TestUntaggedResolvesListedARNsAndSkipsFailedListers(t *testing.T) {
	listers := []arnLister{
		func(context.Context, aws.Config, scope) ([]string, error) {
			return []string{"arn:aws:lambda:us-east-1:111111111111:function:never-tagged", "not-an-arn"}, nil
		},
		func(context.Context, aws.Config, scope) ([]string, error) {
			return []string{"arn:aws:s3:::partial-page"}, errors.New("AccessDenied")
		},
		func(context.Context, aws.Config, scope) ([]string, error) {
			return []string{"arn:aws:s3:::never-tagged-bucket"}, nil
		},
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
