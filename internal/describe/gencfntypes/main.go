// Command gencfntypes rewrites internal/describe/cfntypes.txt: every public AWS
// CloudFormation resource type Cloud Control can read. Needs AWS credentials.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"slices"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/cloudformation"
	cfntypes "github.com/aws/aws-sdk-go-v2/service/cloudformation/types"
)

func main() {
	out := flag.String("out", "internal/describe/cfntypes.txt", "file to write")
	region := flag.String("region", "us-east-1", "region to read the registry from")
	flag.Parse()
	ctx := context.Background()
	// ListTypes throttles hard; retry patiently.
	cfg, err := config.LoadDefaultConfig(ctx, config.WithRegion(*region),
		config.WithRetryMaxAttempts(10), config.WithRetryMode(aws.RetryModeAdaptive))
	if err != nil {
		fail(err)
	}
	cf := cloudformation.NewFromConfig(cfg)
	var names []string
	// NON_PROVISIONABLE types have no Cloud Control handlers.
	for _, pt := range []cfntypes.ProvisioningType{cfntypes.ProvisioningTypeFullyMutable, cfntypes.ProvisioningTypeImmutable} {
		p := cloudformation.NewListTypesPaginator(cf, &cloudformation.ListTypesInput{
			Visibility: cfntypes.VisibilityPublic, Type: cfntypes.RegistryTypeResource, ProvisioningType: pt,
			Filters: &cfntypes.TypeFilters{Category: cfntypes.CategoryAwsTypes},
		})
		for p.HasMorePages() {
			page, err := p.NextPage(ctx)
			if err != nil {
				fail(err)
			}
			for _, t := range page.TypeSummaries {
				names = append(names, aws.ToString(t.TypeName))
			}
		}
	}
	slices.Sort(names)
	names = slices.Compact(names)
	if err := os.WriteFile(*out, []byte(strings.Join(names, "\n")+"\n"), 0o644); err != nil {
		fail(err)
	}
	fmt.Fprintf(os.Stderr, "%d types -> %s\n", len(names), *out)
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, err)
	os.Exit(1)
}
