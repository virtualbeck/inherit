package discover

import (
	"context"
	"fmt"
	"slices"
	"sync"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
	elbv2 "github.com/aws/aws-sdk-go-v2/service/elasticloadbalancingv2"
	"github.com/aws/aws-sdk-go-v2/service/lambda"
	"github.com/aws/aws-sdk-go-v2/service/rds"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/sns"
	"github.com/aws/aws-sdk-go-v2/service/transfer"

	"github.com/virtualbeck/inherit/model"
)

type scope struct {
	Region, Partition, Account string
}

func (s scope) ec2ARN(kind, id string) string {
	return fmt.Sprintf("arn:%s:ec2:%s:%s:%s/%s", s.Partition, s.Region, s.Account, kind, id)
}

// arnLister lists every resource of one kind by ARN, tagged or not.
type arnLister func(ctx context.Context, cfg aws.Config, s scope) ([]string, error)

// lister names every API its List calls: listers sharing an API never run at once, so no API sees more calls than a one-by-one sweep makes.
type lister struct {
	APIs []string
	List arnLister
}

// The Tagging API never returns a resource that has never carried a tag.
var (
	regionalListers = []lister{
		{[]string{"lambda"}, listLambdaFunctions},
		{[]string{"ec2"}, listVPCs},
		{[]string{"ec2"}, listSubnets},
		{[]string{"ec2"}, listNetworkACLs},
		{[]string{"ec2"}, listSecurityGroups},
		{[]string{"ec2"}, listVolumes},
		{[]string{"rds"}, listDBInstances},
		{[]string{"rds"}, listDBClusters},
		{[]string{"sns"}, listSNSTopics},
		{[]string{"elasticloadbalancing"}, listLoadBalancersAndListeners},
		{[]string{"transfer"}, listTransferServersAndUsers},
	}
	globalListers = []lister{{[]string{"s3"}, listS3Buckets}}
)

func init() {
	regionalListers = append(regionalListers, cloudControlListers(false)...)
	globalListers = append(globalListers, cloudControlListers(true)...)
}

func untagged(ctx context.Context, cfg aws.Config, s scope, listers []lister) ([]model.Resource, []error) {
	locks := map[string]*sync.Mutex{}
	for _, l := range listers {
		for _, api := range l.APIs {
			if locks[api] == nil {
				locks[api] = &sync.Mutex{}
			}
		}
	}

	type result struct {
		arns []string
		err  error
	}
	results := make([]result, len(listers))
	var wg sync.WaitGroup
	for i, l := range listers {
		wg.Go(func() {
			apis := slices.Sorted(slices.Values(l.APIs)) // one lock order everywhere, so no deadlock
			apis = slices.Compact(apis)
			for _, api := range apis {
				locks[api].Lock()
			}
			defer func() {
				for _, api := range apis {
					locks[api].Unlock()
				}
			}()
			arns, err := l.List(ctx, cfg, s)
			results[i] = result{arns, err}
		})
	}
	wg.Wait()

	var (
		out  []model.Resource
		errs []error
	)
	for _, r := range results {
		if r.err != nil {
			errs = append(errs, fmt.Errorf("%s: list untagged: %w", s.Region, r.err))
			continue
		}
		for _, arn := range r.arns {
			if res, ok := resourceFromARN(arn); ok {
				out = append(out, res)
			}
		}
	}
	return out, errs
}

// addNew keeps the first copy of each ARN, so tagged results win over listed ones.
func addNew(byARN map[string]model.Resource, res []model.Resource) {
	for _, r := range res {
		if _, ok := byARN[r.ARN]; !ok {
			byARN[r.ARN] = r
		}
	}
}

func listLambdaFunctions(ctx context.Context, cfg aws.Config, s scope) ([]string, error) {
	p := lambda.NewListFunctionsPaginator(lambda.NewFromConfig(cfg, func(o *lambda.Options) { o.Region = s.Region }), &lambda.ListFunctionsInput{})
	var arns []string
	for p.HasMorePages() {
		page, err := p.NextPage(ctx)
		if err != nil {
			return nil, err
		}
		for _, f := range page.Functions {
			arns = append(arns, aws.ToString(f.FunctionArn))
		}
	}
	return arns, nil
}

func listS3Buckets(ctx context.Context, cfg aws.Config, s scope) ([]string, error) {
	p := s3.NewListBucketsPaginator(s3.NewFromConfig(cfg, func(o *s3.Options) { o.Region = s.Region }), &s3.ListBucketsInput{})
	var arns []string
	for p.HasMorePages() {
		page, err := p.NextPage(ctx)
		if err != nil {
			return nil, err
		}
		for _, b := range page.Buckets {
			arns = append(arns, fmt.Sprintf("arn:%s:s3:::%s", s.Partition, aws.ToString(b.Name)))
		}
	}
	return arns, nil
}

func ec2Client(cfg aws.Config, s scope) *ec2.Client {
	return ec2.NewFromConfig(cfg, func(o *ec2.Options) { o.Region = s.Region })
}

func listVPCs(ctx context.Context, cfg aws.Config, s scope) ([]string, error) {
	p := ec2.NewDescribeVpcsPaginator(ec2Client(cfg, s), &ec2.DescribeVpcsInput{})
	var vpcs []ec2types.Vpc
	for p.HasMorePages() {
		page, err := p.NextPage(ctx)
		if err != nil {
			return nil, err
		}
		vpcs = append(vpcs, page.Vpcs...)
	}
	return vpcARNs(s, vpcs), nil
}

// The default VPC comes from the default-network gap-filler; listing it too would duplicate it.
func vpcARNs(s scope, vpcs []ec2types.Vpc) []string {
	var arns []string
	for _, v := range vpcs {
		if aws.ToBool(v.IsDefault) {
			continue
		}
		arns = append(arns, s.ec2ARN("vpc", aws.ToString(v.VpcId)))
	}
	return arns
}

func listSubnets(ctx context.Context, cfg aws.Config, s scope) ([]string, error) {
	p := ec2.NewDescribeSubnetsPaginator(ec2Client(cfg, s), &ec2.DescribeSubnetsInput{})
	var arns []string
	for p.HasMorePages() {
		page, err := p.NextPage(ctx)
		if err != nil {
			return nil, err
		}
		for _, sn := range page.Subnets {
			arns = append(arns, s.ec2ARN("subnet", aws.ToString(sn.SubnetId)))
		}
	}
	return arns, nil
}

func listNetworkACLs(ctx context.Context, cfg aws.Config, s scope) ([]string, error) {
	p := ec2.NewDescribeNetworkAclsPaginator(ec2Client(cfg, s), &ec2.DescribeNetworkAclsInput{})
	var arns []string
	for p.HasMorePages() {
		page, err := p.NextPage(ctx)
		if err != nil {
			return nil, err
		}
		for _, acl := range page.NetworkAcls {
			arns = append(arns, s.ec2ARN("network-acl", aws.ToString(acl.NetworkAclId)))
		}
	}
	return arns, nil
}

func listSecurityGroups(ctx context.Context, cfg aws.Config, s scope) ([]string, error) {
	p := ec2.NewDescribeSecurityGroupsPaginator(ec2Client(cfg, s), &ec2.DescribeSecurityGroupsInput{})
	var groups []ec2types.SecurityGroup
	for p.HasMorePages() {
		page, err := p.NextPage(ctx)
		if err != nil {
			return nil, err
		}
		groups = append(groups, page.SecurityGroups...)
	}
	return securityGroupARNs(s, groups), nil
}

// Default groups come from the default-network gap-filler; listing them too would duplicate them.
func securityGroupARNs(s scope, groups []ec2types.SecurityGroup) []string {
	var arns []string
	for _, g := range groups {
		if aws.ToString(g.GroupName) == "default" {
			continue
		}
		arns = append(arns, s.ec2ARN("security-group", aws.ToString(g.GroupId)))
	}
	return arns
}

func listVolumes(ctx context.Context, cfg aws.Config, s scope) ([]string, error) {
	p := ec2.NewDescribeVolumesPaginator(ec2Client(cfg, s), &ec2.DescribeVolumesInput{})
	var arns []string
	for p.HasMorePages() {
		page, err := p.NextPage(ctx)
		if err != nil {
			return nil, err
		}
		for _, v := range page.Volumes {
			arns = append(arns, s.ec2ARN("volume", aws.ToString(v.VolumeId)))
		}
	}
	return arns, nil
}

func rdsClient(cfg aws.Config, s scope) *rds.Client {
	return rds.NewFromConfig(cfg, func(o *rds.Options) { o.Region = s.Region })
}

func listDBInstances(ctx context.Context, cfg aws.Config, s scope) ([]string, error) {
	p := rds.NewDescribeDBInstancesPaginator(rdsClient(cfg, s), &rds.DescribeDBInstancesInput{})
	var arns []string
	for p.HasMorePages() {
		page, err := p.NextPage(ctx)
		if err != nil {
			return nil, err
		}
		for _, db := range page.DBInstances {
			arns = append(arns, aws.ToString(db.DBInstanceArn))
		}
	}
	return arns, nil
}

func listDBClusters(ctx context.Context, cfg aws.Config, s scope) ([]string, error) {
	p := rds.NewDescribeDBClustersPaginator(rdsClient(cfg, s), &rds.DescribeDBClustersInput{})
	var arns []string
	for p.HasMorePages() {
		page, err := p.NextPage(ctx)
		if err != nil {
			return nil, err
		}
		for _, c := range page.DBClusters {
			arns = append(arns, aws.ToString(c.DBClusterArn))
		}
	}
	return arns, nil
}

func listSNSTopics(ctx context.Context, cfg aws.Config, s scope) ([]string, error) {
	p := sns.NewListTopicsPaginator(sns.NewFromConfig(cfg, func(o *sns.Options) { o.Region = s.Region }), &sns.ListTopicsInput{})
	var arns []string
	for p.HasMorePages() {
		page, err := p.NextPage(ctx)
		if err != nil {
			return nil, err
		}
		for _, t := range page.Topics {
			arns = append(arns, aws.ToString(t.TopicArn))
		}
	}
	return arns, nil
}

func listLoadBalancersAndListeners(ctx context.Context, cfg aws.Config, s scope) ([]string, error) {
	cl := elbv2.NewFromConfig(cfg, func(o *elbv2.Options) { o.Region = s.Region })
	p := elbv2.NewDescribeLoadBalancersPaginator(cl, &elbv2.DescribeLoadBalancersInput{})
	var arns []string
	for p.HasMorePages() {
		page, err := p.NextPage(ctx)
		if err != nil {
			return nil, err
		}
		for _, lb := range page.LoadBalancers {
			arns = append(arns, aws.ToString(lb.LoadBalancerArn))
			lp := elbv2.NewDescribeListenersPaginator(cl, &elbv2.DescribeListenersInput{LoadBalancerArn: lb.LoadBalancerArn})
			for lp.HasMorePages() {
				lpage, err := lp.NextPage(ctx)
				if err != nil {
					return nil, err
				}
				for _, l := range lpage.Listeners {
					arns = append(arns, aws.ToString(l.ListenerArn))
				}
			}
		}
	}
	return arns, nil
}

func listTransferServersAndUsers(ctx context.Context, cfg aws.Config, s scope) ([]string, error) {
	cl := transfer.NewFromConfig(cfg, func(o *transfer.Options) { o.Region = s.Region })
	p := transfer.NewListServersPaginator(cl, &transfer.ListServersInput{})
	var arns []string
	for p.HasMorePages() {
		page, err := p.NextPage(ctx)
		if err != nil {
			return nil, err
		}
		for _, srv := range page.Servers {
			arns = append(arns, aws.ToString(srv.Arn))
			up := transfer.NewListUsersPaginator(cl, &transfer.ListUsersInput{ServerId: srv.ServerId})
			for up.HasMorePages() {
				upage, err := up.NextPage(ctx)
				if err != nil {
					return nil, err
				}
				for _, u := range upage.Users {
					arns = append(arns, aws.ToString(u.Arn))
				}
			}
		}
	}
	return arns, nil
}
