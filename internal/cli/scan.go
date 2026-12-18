package cli

import (
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/cloudcontrol"
	"github.com/spf13/cobra"

	"github.com/virtualbeck/inherit/internal/awsx"
	"github.com/virtualbeck/inherit/internal/baseline"
	"github.com/virtualbeck/inherit/internal/describe"
	"github.com/virtualbeck/inherit/internal/discover"
	"github.com/virtualbeck/inherit/internal/hydrate"
	"github.com/virtualbeck/inherit/internal/prune"
	"github.com/virtualbeck/inherit/internal/redact"
	"github.com/virtualbeck/inherit/internal/version"
)

const scanConcurrency = 8

func scanCmd() *cobra.Command {
	var (
		profile          string
		regions          []string
		out              string
		servicesExclude  []string
		servicesInclude  []string
		includeEphemeral bool
		includeDefaults  bool
		describeUnmapped bool
		baselineMatch    []string
		gen              genFlags
		debug            bool
		yes              bool
	)
	cmd := &cobra.Command{
		Use:   "scan",
		Short: "Discover the account (read-only) and generate the OpenTofu/Terraform project",
		Long: "Discover the account using read-only AWS APIs only, then write the project:\n" +
			"  inventory.json          what was found (secrets redacted)\n" +
			"  inventory.secrets.json  the redacted values (local only, gitignored)\n" +
			"  *.tf, modules/          the generated OpenTofu/Terraform project\n\n" +
			"Next: `inherit plan <dir>`, then `inherit import <dir>`.",
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx := cmd.Context()
			patterns, err := compileBaseline(baselineMatch)
			if err != nil {
				return err
			}

			cfg, err := awsx.Load(ctx, firstNonEmpty(regions), profile)
			if err != nil {
				return err
			}
			id, err := awsx.ResolveIdentity(ctx, cfg)
			if err != nil {
				return err
			}
			explicitRegions := len(regions) > 0
			if len(regions) == 0 {
				regions, err = awsx.EnabledRegions(ctx, cfg)
				if err != nil {
					return err
				}
			}
			if out == "" {
				out = defaultOutDir(id.Account)
			}
			absOut, _ := filepath.Abs(out)

			fmt.Fprintln(os.Stderr, "inherit scan will run read-only against:")
			fmt.Fprintf(os.Stderr, "  account    %s\n", id.Account)
			fmt.Fprintf(os.Stderr, "  identity   %s\n", id.ARN)
			if profile != "" {
				fmt.Fprintf(os.Stderr, "  profile    %s\n", profile)
			}
			fmt.Fprintf(os.Stderr, "  regions    %s\n", strings.Join(regions, ", "))
			fmt.Fprintf(os.Stderr, "  output     %s\n\n", absOut)

			if !yes {
				ok, err := confirm(ctx, "Proceed? [y/N] ")
				if err != nil {
					return err
				}
				if !ok {
					fmt.Fprintln(os.Stderr, "aborted.")
					return nil
				}
			}

			fmt.Fprintln(os.Stderr, "discovering ...")
			inv, ephem, excl, err := discover.Sweep(ctx, cfg, discover.Options{
				Account:          id.Account,
				Partition:        id.Partition,
				Regions:          regions,
				Concurrency:      scanConcurrency,
				IncludeEphemeral: includeEphemeral,
				Exclude:          servicesExclude,
				Services:         servicesInclude,
				OnRegion: func(region string, found int, err error) {
					switch {
					case err != nil:
						fmt.Fprintf(os.Stderr, "  ! %-16s %v\n", region, err)
					case debug || found > 0:
						fmt.Fprintf(os.Stderr, "  %-16s %d\n", region, found)
					}
				},
				OnListError: func(err error) {
					fmt.Fprintf(os.Stderr, "  ! %v\n", err)
				},
			})
			if err != nil {
				return err
			}
			fmt.Fprintf(os.Stderr, "\nfound %d resources across %s", len(inv.Resources), plural(len(regions), "region"))
			if ephem > 0 {
				fmt.Fprintf(os.Stderr, " (%d ephemeral skipped)", ephem)
			}
			if excl > 0 {
				fmt.Fprintf(os.Stderr, " (%d excluded)", excl)
			}
			fmt.Fprintln(os.Stderr)

			fmt.Fprintln(os.Stderr, "hydrating ...")
			st, err := hydrate.Run(ctx, cfg, &inv, hydrate.Options{})
			if err != nil {
				return err
			}
			if undescribed := sum(st.Unmapped) + sum(st.NoHydrator); describeUnmapped && undescribed > 0 {
				fmt.Fprintln(os.Stderr, "describing unmapped and hydrator-less resources through Cloud Control ...")
				ds := describe.Unmapped(ctx, cloudcontrol.NewFromConfig(cfg), &inv)
				hs := describe.Hydrate(&inv)
				fmt.Fprintf(os.Stderr, "  %d of %d described, %d of them emitted from plan-tested types\n",
					sum(ds.Described), undescribed, sum(hs.Hydrated))
				if debug {
					for _, e := range append(ds.Errors, hs.Errors...) {
						fmt.Fprintf(os.Stderr, "  ! %v\n", e)
					}
					for tf, n := range hs.Unsupported {
						fmt.Fprintf(os.Stderr, "  - %s: %d described only (a shape no plan has checked yet)\n", tf, n)
					}
				}
			}
			inv.ToolVersion = version.Version
			marked := baseline.Mark(&inv, patterns)
			cov := coverageReport(inv, st)
			fmt.Fprintf(os.Stderr, "  %d hydrated, %d awaiting a hydrator, %d unmapped types, %d skipped on purpose\n",
				st.Hydrated, sum(st.NoHydrator), len(st.Unmapped), sum(st.Skipped))
			if len(marked) > 0 {
				fmt.Fprintf(os.Stderr, "  %d organization baseline resources marked (%s)\n", sum(marked), describeCounts(marked))
			}
			if debug {
				for _, e := range st.Errors {
					fmt.Fprintf(os.Stderr, "  ! %v\n", e)
				}
				for _, e := range st.Skips {
					fmt.Fprintf(os.Stderr, "  - %v\n", e)
				}
			}

			pr := prune.Noise(&inv, prune.Options{
				IncludeDefaults: includeDefaults,
				KeepAllRegions:  explicitRegions,
			})
			if !pr.Empty() {
				fmt.Fprintf(os.Stderr, "  pruned %d default + %d singleton resources", pr.Defaults, pr.Singletons)
				if len(pr.Regions) > 0 {
					fmt.Fprintf(os.Stderr, "; %d regions with nothing in use dropped (%s)", len(pr.Regions), strings.Join(pr.Regions, ", "))
				}
				fmt.Fprintf(os.Stderr, "\n  %d resources across %s kept (--include-defaults to keep everything)\n",
					len(inv.Resources), plural(len(inv.Regions), "region"))
			}

			secrets := redact.Split(&inv)

			if err := os.MkdirAll(absOut, 0o755); err != nil {
				return err
			}
			// before the secrets file exists
			if err := writeGitignore(absOut); err != nil {
				return err
			}
			if err := writeJSON(filepath.Join(absOut, inventoryFile), inv, 0o644); err != nil {
				return err
			}
			if err := writeJSON(filepath.Join(absOut, secretsFile), secrets, 0o600); err != nil {
				return err
			}
			if err := writeJSON(filepath.Join(absOut, coverageFile), cov, 0o644); err != nil {
				return err
			}
			if len(secrets) > 0 {
				fmt.Fprintf(os.Stderr, "  %d secret values redacted into %s (local only, gitignored)\n", len(secrets), secretsFile)
			}

			if err := generate(inv, absOut, gen); err != nil {
				return err
			}
			fmt.Fprintf(os.Stderr, "\nnext: inherit plan %s\n", relOrAbs(absOut))
			return nil
		},
	}
	f := cmd.Flags()
	f.StringVar(&profile, "profile", "", "AWS profile (default: AWS_PROFILE, then \"default\")")
	f.StringSliceVar(&regions, "regions", nil, "regions to scan (default: all enabled)")
	f.StringVarP(&out, "out", "o", "", "output directory (default: ./inherit-<account>, timestamped if it already exists)")
	f.StringSliceVar(&servicesExclude, "services-exclude", nil, "AWS services or service:type to skip")
	f.StringSliceVar(&servicesInclude, "services-include", nil, "scan ONLY these AWS services")
	f.BoolVar(&includeEphemeral, "include-ephemeral", false, "keep snapshots / AMIs / backups / running ECS tasks (skipped by default)")
	f.StringArrayVar(&baselineMatch, "baseline", nil, "regex for organization-specific baseline, matched against IDs, ARNs and config values (repeatable)")
	f.BoolVar(&includeDefaults, "include-defaults", false, "keep AWS-created default VPCs/SGs and per-region setting singletons, and every region (pruned by default)")
	f.BoolVar(&describeUnmapped, "describe-unmapped", true, "record Cloud Control's read-only description of resources with no Terraform mapping or no hydrator in inventory.json; plan-tested types also get HCL")
	gen.register(f)
	f.BoolVar(&debug, "debug", false, "verbose diagnostics")
	f.BoolVarP(&yes, "yes", "y", false, "skip the confirmation prompt")
	return cmd
}

// Timestamped if taken: stale state breaks re-runs.
func defaultOutDir(account string) string {
	dir := "inherit-" + account
	if _, err := os.Stat(dir); err == nil {
		dir = fmt.Sprintf("%s-%d", dir, time.Now().Unix())
	}
	return dir
}

func firstNonEmpty(ss []string) string {
	for _, s := range ss {
		if s != "" {
			return s
		}
	}
	return ""
}

func sum(m map[string]int) int {
	n := 0
	for _, v := range m {
		n += v
	}
	return n
}

func writeJSON(path string, v any, mode os.FileMode) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(path, append(b, '\n'), mode); err != nil {
		return err
	}
	// WriteFile keeps an existing file's mode.
	return os.Chmod(path, mode)
}

func relOrAbs(dir string) string {
	wd, err := os.Getwd()
	if err != nil {
		return dir
	}
	if rel, err := filepath.Rel(wd, dir); err == nil && !strings.HasPrefix(rel, "..") {
		return rel
	}
	return dir
}

func plural(n int, word string) string {
	if n == 1 {
		return "1 " + word
	}
	return fmt.Sprintf("%d %ss", n, word)
}

func compileBaseline(exprs []string) ([]*regexp.Regexp, error) {
	var out []*regexp.Regexp
	for _, e := range exprs {
		re, err := regexp.Compile(e)
		if err != nil {
			return nil, fmt.Errorf("--baseline %q: %w", e, err)
		}
		out = append(out, re)
	}
	return out, nil
}

func describeCounts(m map[string]int) string {
	var parts []string
	for _, k := range slices.Sorted(maps.Keys(m)) {
		parts = append(parts, fmt.Sprintf("%s %d", k, m[k]))
	}
	return strings.Join(parts, ", ")
}
