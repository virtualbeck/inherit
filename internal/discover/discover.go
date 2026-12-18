// Package discover sweeps the Tagging API across regions.
package discover

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/resourcegroupstaggingapi"
	rgttypes "github.com/aws/aws-sdk-go-v2/service/resourcegroupstaggingapi/types"
	"github.com/virtualbeck/inherit/internal/par"
	"github.com/virtualbeck/inherit/model"
)

type Options struct {
	Account          string
	Partition        string
	Regions          []string
	Concurrency      int
	IncludeEphemeral bool
	// Exclude entries: "service" or "service:arn-type".
	Exclude []string
	// Services, if set, is an allowlist applied first.
	Services []string
	OnRegion func(region string, found int, err error)
	// OnListError reports an untagged-resource listing that failed; discovery goes on without it.
	OnListError func(err error)
}

// Backups, snapshots, sessions, and types emitted via fanout.
var ephemeral = map[[2]string]bool{
	{"ec2", "snapshot"}:                            true, // EBS snapshots
	{"ec2", "image"}:                               true, // AMIs
	{"ec2", "spot-instances-request"}:              true,
	{"ec2", "security-group-rule"}:                 true, // emitted via the aws_security_group fanout
	{"elasticloadbalancing", "listener-rule"}:      true, // emitted via the aws_lb_listener fanout
	{"application-autoscaling", "scalable-target"}: true, // emitted via the app-autoscaling gap-filler
	{"elasticfilesystem", "access-point"}:          true, // emitted via the aws_efs_file_system fanout
	{"rds", "snapshot"}:                            true,
	{"rds", "cluster-snapshot"}:                    true,
	{"backup", "recovery-point"}:                   true,
	{"elasticache", "snapshot"}:                    true,
	{"redshift", "snapshot"}:                       true,
	{"dynamodb", "backup"}:                         true,
	{"ssm", "session"}:                             true,
	{"ssm", "automation-execution"}:                true,
	{"ssm", "managed-instance"}:                    true,
	{"athena", "query-execution"}:                  true,
	{"glue", "job-run"}:                            true,
	{"sagemaker", "processing-job"}:                true,
	{"sagemaker", "training-job"}:                  true,
	{"sagemaker", "transform-job"}:                 true,
	{"cloudformation", "changeSet"}:                true,
	{"connect", "contact-evaluation"}:              true,
	{"ecs", "task"}:                                true, // running tasks are runtime state started by services
}

func IsEphemeral(r model.Resource) bool { return ephemeral[[2]string{r.Service, r.Type}] }

// filterResources applies allowlist, excludes and the ephemeral filter.
func filterResources(res []model.Resource, allow map[string]bool, excludedServices map[string]bool, excludedTypes map[[2]string]bool, includeEphemeral bool) ([]model.Resource, int) {
	var kept []model.Resource
	var excludedHits int
	for _, r := range res {
		svc := strings.ToLower(r.Service)
		if allow != nil && !allow[svc] {
			excludedHits++
			continue
		}
		if excludedServices[svc] || excludedTypes[[2]string{svc, strings.ToLower(r.Type)}] {
			excludedHits++
			continue
		}
		if !includeEphemeral && IsEphemeral(r) {
			continue
		}
		kept = append(kept, r)
	}
	return kept, excludedHits
}

func excludeSet(entries []string) (services map[string]bool, types map[[2]string]bool) {
	for _, e := range entries {
		e = strings.ToLower(strings.TrimSpace(e))
		if e == "" {
			continue
		}
		if svc, typ, ok := strings.Cut(e, ":"); ok {
			if types == nil {
				types = map[[2]string]bool{}
			}
			types[[2]string{svc, typ}] = true
			continue
		}
		if services == nil {
			services = map[string]bool{}
		}
		services[e] = true
	}
	return services, types
}

func servicesAllowSet(services []string) map[string]bool {
	if len(services) == 0 {
		return nil
	}
	set := make(map[string]bool, len(services))
	for _, s := range services {
		set[strings.ToLower(strings.TrimSpace(s))] = true
	}
	return set
}

// Sweep lists tagged resources; returns skip counts too.
func Sweep(ctx context.Context, cfg aws.Config, opt Options) (model.Inventory, int, int, error) {
	if opt.Concurrency <= 0 {
		opt.Concurrency = 8
	}
	allow := servicesAllowSet(opt.Services)
	excludedServices, excludedTypes := excludeSet(opt.Exclude)

	var (
		mu           sync.Mutex
		byARN        = map[string]model.Resource{}
		errs         []error
		skipped      int
		excludedHits int
	)
	par.Each(opt.Regions, opt.Concurrency, func(region string) {
		res, err := sweepRegion(ctx, cfg, region)
		var listErrs []error
		if err == nil {
			var listed []model.Resource
			listed, listErrs = untagged(ctx, cfg, scope{Region: region, Partition: opt.Partition, Account: opt.Account}, regionalListers)
			res = append(res, listed...)
		}
		kept, excludedInRegion := filterResources(res, allow, excludedServices, excludedTypes, opt.IncludeEphemeral)
		if opt.OnRegion != nil {
			opt.OnRegion(region, len(kept), err)
		}
		mu.Lock()
		defer mu.Unlock()
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", region, err))
			return
		}
		reportListErrors(opt, listErrs)
		excludedHits += excludedInRegion
		skipped += len(res) - excludedInRegion - len(kept)
		addNew(byARN, kept)
	})

	if len(opt.Regions) > 0 && ctx.Err() == nil {
		listed, listErrs := untagged(ctx, cfg, scope{Region: opt.Regions[0], Partition: opt.Partition, Account: opt.Account}, globalListers)
		kept, excludedGlobal := filterResources(listed, allow, excludedServices, excludedTypes, opt.IncludeEphemeral)
		reportListErrors(opt, listErrs)
		excludedHits += excludedGlobal
		addNew(byARN, kept)
	}

	inv := model.Inventory{
		Account:   opt.Account,
		Partition: opt.Partition,
		Regions:   append([]string(nil), opt.Regions...),
		Resources: make([]model.Resource, 0, len(byARN)),
	}
	for _, r := range byARN {
		inv.Resources = append(inv.Resources, r)
	}
	sort.Slice(inv.Resources, func(i, j int) bool { return inv.Resources[i].ARN < inv.Resources[j].ARN })

	if err := ctx.Err(); err != nil {
		return inv, skipped, excludedHits, err // interrupted: incomplete
	}
	if len(inv.Resources) == 0 && len(errs) > 0 {
		return inv, skipped, excludedHits, fmt.Errorf("discovery failed in every region: %v", errs[0])
	}
	return inv, skipped, excludedHits, nil
}

func reportListErrors(opt Options, errs []error) {
	if opt.OnListError == nil {
		return
	}
	for _, err := range errs {
		opt.OnListError(err)
	}
}

func sweepRegion(ctx context.Context, cfg aws.Config, region string) ([]model.Resource, error) {
	c := resourcegroupstaggingapi.NewFromConfig(cfg, func(o *resourcegroupstaggingapi.Options) {
		o.Region = region
	})
	p := resourcegroupstaggingapi.NewGetResourcesPaginator(c, &resourcegroupstaggingapi.GetResourcesInput{
		ResourcesPerPage: aws.Int32(100),
	})

	var out []model.Resource
	for p.HasMorePages() {
		page, err := p.NextPage(ctx)
		if err != nil {
			return nil, err
		}
		for _, m := range page.ResourceTagMappingList {
			if r, ok := toResource(m); ok {
				out = append(out, r)
			}
		}
	}
	return out, nil
}

// connectSubResource turns <instance>/<kind>/<id> into kind and the provider's <instance>:<id> import form.
func connectSubResource(rtype, id string) (string, string) {
	parts := strings.Split(id, "/")
	if len(parts) != 3 {
		return rtype, id
	}
	return parts[1], parts[0] + ":" + parts[2]
}

func toResource(m rgttypes.ResourceTagMapping) (model.Resource, bool) {
	r, ok := resourceFromARN(aws.ToString(m.ResourceARN))
	if !ok {
		return model.Resource{}, false
	}
	for _, t := range m.Tags {
		k := aws.ToString(t.Key)
		// Provider never stores aws:* tags; emitting them drifts.
		if strings.HasPrefix(k, "aws:") {
			continue
		}
		if r.Tags == nil {
			r.Tags = map[string]string{}
		}
		r.Tags[k] = aws.ToString(t.Value)
	}
	return r, true
}

func resourceFromARN(arn string) (model.Resource, bool) {
	partition, service, region, account, resource, ok := model.ParseARN(arn)
	if !ok {
		return model.Resource{}, false
	}
	// apigateway ARNs have a leading slash: ::/restapis/<id>
	resource = strings.TrimPrefix(resource, "/")
	rtype, id := model.SplitResource(resource)
	if service == "connect" && rtype == "instance" {
		rtype, id = connectSubResource(rtype, id)
	}
	r := model.Resource{
		ARN:     arn,
		Service: service,
		Type:    rtype,
		Region:  region,
		Account: account,
		ID:      id,
	}
	_ = partition
	return r, true
}
