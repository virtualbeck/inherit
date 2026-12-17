package discover

import (
	"context"
	"fmt"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/cloudcontrol"
)

// cloudControlType lists one CloudFormation type through Cloud Control and turns each identifier into the Tagging API's ARN.
type cloudControlType struct {
	TypeName string
	// API is the service Cloud Control calls on our behalf.
	API string
	// HomeRegion, if set, makes the type global: listed once, from this region.
	HomeRegion string
	ARN        func(s scope, identifier string) string
}

var cloudControlTypes = []cloudControlType{
	{
		TypeName: "AWS::DynamoDB::Table", API: "dynamodb",
		ARN: func(s scope, name string) string {
			return fmt.Sprintf("arn:%s:dynamodb:%s:%s:table/%s", s.Partition, s.Region, s.Account, name)
		},
	},
	{
		TypeName: "AWS::CloudFront::Distribution", API: "cloudfront",
		HomeRegion: "us-east-1",
		ARN: func(s scope, id string) string {
			return fmt.Sprintf("arn:%s:cloudfront::%s:distribution/%s", s.Partition, s.Account, id)
		},
	},
	{
		TypeName: "AWS::EC2::EIP", API: "ec2",
		ARN: func(s scope, publicIPAndAllocationID string) string {
			_, allocationID, _ := strings.Cut(publicIPAndAllocationID, "|")
			return s.ec2ARN("elastic-ip", allocationID)
		},
	},
	{
		TypeName: "AWS::EC2::RouteTable", API: "ec2",
		ARN: func(s scope, id string) string { return s.ec2ARN("route-table", id) },
	},
	{
		TypeName: "AWS::Logs::LogGroup", API: "logs",
		ARN: func(s scope, name string) string {
			return fmt.Sprintf("arn:%s:logs:%s:%s:log-group:%s", s.Partition, s.Region, s.Account, name)
		},
	},
	{
		TypeName: "AWS::Cognito::UserPool", API: "cognito-idp",
		ARN: func(s scope, id string) string {
			return fmt.Sprintf("arn:%s:cognito-idp:%s:%s:userpool/%s", s.Partition, s.Region, s.Account, id)
		},
	},
	{TypeName: "AWS::ElasticLoadBalancingV2::TargetGroup", API: "elasticloadbalancing", ARN: identifierIsARN},
	{TypeName: "AWS::Events::Rule", API: "events", ARN: identifierIsARN},
	{TypeName: "AWS::CloudFormation::Stack", API: "cloudformation", ARN: identifierIsARN},
	{TypeName: "AWS::CertificateManager::Certificate", API: "acm", ARN: identifierIsARN},
	{
		TypeName: "AWS::Backup::BackupPlan", API: "backup",
		ARN: func(s scope, id string) string {
			return fmt.Sprintf("arn:%s:backup:%s:%s:backup-plan:%s", s.Partition, s.Region, s.Account, id)
		},
	},
	{
		TypeName: "AWS::SSM::Parameter", API: "ssm",
		ARN: func(s scope, name string) string {
			return fmt.Sprintf("arn:%s:ssm:%s:%s:parameter/%s", s.Partition, s.Region, s.Account, strings.TrimPrefix(name, "/"))
		},
	},
	{
		TypeName: "AWS::KMS::Key", API: "kms",
		ARN: func(s scope, id string) string {
			return fmt.Sprintf("arn:%s:kms:%s:%s:key/%s", s.Partition, s.Region, s.Account, id)
		},
	},
	{
		TypeName: "AWS::SQS::Queue", API: "sqs",
		ARN: func(s scope, queueURL string) string {
			return fmt.Sprintf("arn:%s:sqs:%s:%s:%s", s.Partition, s.Region, s.Account, queueURL[strings.LastIndex(queueURL, "/")+1:])
		},
	},
	{
		TypeName: "AWS::Kinesis::Stream", API: "kinesis",
		ARN: func(s scope, name string) string {
			return fmt.Sprintf("arn:%s:kinesis:%s:%s:stream/%s", s.Partition, s.Region, s.Account, name)
		},
	},
	{
		TypeName: "AWS::Route53::HostedZone", API: "route53",
		HomeRegion: "us-east-1",
		ARN: func(s scope, id string) string {
			return fmt.Sprintf("arn:%s:route53:::hostedzone/%s", s.Partition, id)
		},
	},
}

func identifierIsARN(_ scope, arn string) string { return arn }

func cloudControlListers(global bool) []lister {
	var out []lister
	for _, t := range cloudControlTypes {
		if (t.HomeRegion != "") == global {
			out = append(out, lister{APIs: []string{"cloudcontrol", t.API}, List: t.lister()})
		}
	}
	return out
}

func (t cloudControlType) lister() arnLister {
	return func(ctx context.Context, cfg aws.Config, s scope) ([]string, error) {
		if t.HomeRegion != "" {
			s.Region = t.HomeRegion
		}
		cl := cloudcontrol.NewFromConfig(cfg, func(o *cloudcontrol.Options) { o.Region = s.Region })
		p := cloudcontrol.NewListResourcesPaginator(cl, &cloudcontrol.ListResourcesInput{TypeName: aws.String(t.TypeName)})
		var arns []string
		for p.HasMorePages() {
			page, err := p.NextPage(ctx)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", t.TypeName, err)
			}
			for _, d := range page.ResourceDescriptions {
				if id := aws.ToString(d.Identifier); id != "" {
					arns = append(arns, t.ARN(s, id))
				}
			}
		}
		return arns, nil
	}
}
