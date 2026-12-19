// Package describe records Cloud Control's view of resources inherit has no Terraform mapping for.
package describe

import (
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/cloudcontrol"

	"github.com/virtualbeck/inherit/internal/hydrate"
	"github.com/virtualbeck/inherit/internal/par"
	"github.com/virtualbeck/inherit/model"
)

//go:embed cfntypes.txt
var cfnTypesFile string

// cfnTypes maps a squashed lowercase "<namespace><name>" to its CloudFormation type name.
var cfnTypes = func() map[string]string {
	m := map[string]string{}
	for _, name := range strings.Fields(cfnTypesFile) {
		m[squash(strings.TrimPrefix(name, "AWS::"))] = name
	}
	return m
}()

func squash(s string) string {
	return strings.NewReplacer("::", "", "-", "", "_", "").Replace(strings.ToLower(s))
}

// arnTypeAliases maps an ARN "service.type" whose name differs from its CloudFormation type.
var arnTypeAliases = map[string]string{
	"dms.cert": "AWS::DMS::Certificate",
}

// TypeFor names the CloudFormation type for an ARN's service and resource type, by alias or else by name.
func TypeFor(service, arnType string) (string, bool) {
	if service == "" || arnType == "" {
		return "", false
	}
	if t, ok := arnTypeAliases[strings.ToLower(service+"."+arnType)]; ok {
		return t, true
	}
	t, ok := cfnTypes[squash(service+arnType)]
	return t, ok
}

// Client is the part of the Cloud Control API this package calls.
type Client interface {
	cloudcontrol.ListResourcesAPIClient
	GetResource(ctx context.Context, in *cloudcontrol.GetResourceInput, opts ...func(*cloudcontrol.Options)) (*cloudcontrol.GetResourceOutput, error)
}

// Stats counts described resources by "service.type", the same key coverage.json uses for unmapped ones.
type Stats struct {
	Described map[string]int
	Errors    []error
}

type group struct {
	typeName, region string
	resources        []*model.Resource
}

// Unmapped describes every resource with no Terraform type or no hydrator through Cloud Control; regions run in parallel, one call at a time within each.
func Unmapped(ctx context.Context, c Client, inv *model.Inventory) Stats {
	st := Stats{Described: map[string]int{}}
	byRegion := map[string][]*group{}
	index := map[[2]string]*group{}
	for i := range inv.Resources {
		r := &inv.Resources[i]
		if r.Config != nil || (r.TFType != "" && hydrate.HasHydrator(r.TFType)) {
			continue
		}
		typeName, ok := TypeFor(r.Service, r.Type)
		if !ok {
			continue
		}
		region := r.Region
		if region == "" && len(inv.Regions) > 0 {
			region = inv.Regions[0]
		}
		key := [2]string{typeName, region}
		if index[key] == nil {
			index[key] = &group{typeName: typeName, region: region}
			byRegion[region] = append(byRegion[region], index[key])
		}
		index[key].resources = append(index[key].resources, r)
	}

	regions := slices.Sorted(maps.Keys(byRegion))
	type result struct {
		described []*model.Resource
		errs      []error
	}
	results := make([]result, len(regions))
	par.Each(indexes(len(regions)), 0, func(i int) {
		for _, g := range byRegion[regions[i]] {
			d, errs := describeGroup(ctx, c, g)
			results[i].described = append(results[i].described, d...)
			results[i].errs = append(results[i].errs, errs...)
		}
	})
	for _, r := range results {
		for _, res := range r.described {
			st.Described[res.Service+"."+res.Type]++
		}
		st.Errors = append(st.Errors, r.errs...)
	}
	return st
}

func indexes(n int) []int {
	out := make([]int, n)
	for i := range out {
		out[i] = i
	}
	return out
}

func describeGroup(ctx context.Context, c Client, g *group) ([]*model.Resource, []error) {
	inRegion := func(o *cloudcontrol.Options) { o.Region = g.region }
	var ids []string
	p := cloudcontrol.NewListResourcesPaginator(c, &cloudcontrol.ListResourcesInput{TypeName: aws.String(g.typeName)})
	for p.HasMorePages() {
		page, err := p.NextPage(ctx, inRegion)
		if err != nil {
			return nil, []error{fmt.Errorf("%s: cloudcontrol list %s: %w", g.region, g.typeName, err)}
		}
		for _, d := range page.ResourceDescriptions {
			ids = append(ids, aws.ToString(d.Identifier))
		}
	}

	var (
		described []*model.Resource
		errs      []error
	)
	get := func(id string) (map[string]any, bool) {
		out, err := c.GetResource(ctx, &cloudcontrol.GetResourceInput{TypeName: aws.String(g.typeName), Identifier: aws.String(id)}, inRegion)
		var props map[string]any
		if err == nil && out.ResourceDescription != nil && out.ResourceDescription.Properties != nil {
			err = json.Unmarshal([]byte(*out.ResourceDescription.Properties), &props)
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: cloudcontrol get %s %s: %w", g.region, g.typeName, id, err))
			return nil, false
		}
		return props, true
	}
	record := func(r *model.Resource, id string, props map[string]any) {
		r.CloudControl = &model.CloudControlConfig{TypeName: g.typeName, Identifier: id, Properties: props}
		described = append(described, r)
	}
	unclaimed := func(match func(*model.Resource) bool) *model.Resource {
		for _, r := range g.resources {
			if r.CloudControl == nil && match(r) {
				return r
			}
		}
		return nil
	}

	var unmatched []string
	for _, id := range ids {
		r := unclaimed(func(r *model.Resource) bool { return matches(*r, id) })
		if r == nil {
			unmatched = append(unmatched, id)
			continue
		}
		if props, ok := get(id); ok {
			record(r, id, props)
		}
	}
	// Some identifiers (a Lightsail instance's name) never appear in the ARN; only the properties carry it.
	for _, id := range unmatched {
		if len(described) == len(g.resources) {
			break
		}
		props, ok := get(id)
		if !ok {
			continue
		}
		if r := unclaimed(func(r *model.Resource) bool { return hasARN(props, r.ARN) }); r != nil {
			record(r, id, props)
		}
	}
	return described, errs
}

// matches says whether a Cloud Control identifier names r: its ARN, its ID, or a whole segment of the ARN's resource path after the type.
func matches(r model.Resource, id string) bool {
	if id == "" {
		return false
	}
	if id == r.ARN || id == r.ID || strings.HasSuffix(r.ARN, "/"+id) || strings.HasSuffix(r.ARN, ":"+id) {
		return true
	}
	parts := strings.SplitN(r.ARN, ":", 6)
	if len(parts) < 6 {
		return false
	}
	segs := strings.FieldsFunc(parts[5], func(c rune) bool { return c == '/' || c == ':' })
	return len(segs) > 1 && slices.Contains(segs[1:], id)
}

func hasARN(props map[string]any, arn string) bool {
	for _, v := range props {
		if s, ok := v.(string); ok && s == arn {
			return true
		}
	}
	return false
}
