// Command ccdraft drafts allowlist entries from a scan's recorded Cloud
// Control descriptions: what the generic rules fill, what blocks emitting,
// which properties have no attribute (with suggested renames), and an entry
// to paste into internal/describe/hydrate.go before running make ccplan.
// Offline: it reads inventory.json only.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"maps"
	"os"
	"slices"
	"strings"

	"github.com/virtualbeck/inherit/internal/describe"
	"github.com/virtualbeck/inherit/model"
)

func main() {
	invPath := flag.String("inventory", "", "inventory.json from a scan")
	only := flag.String("cfn", "", "one CloudFormation type (default: every described type not yet allowlisted)")
	tfOverride := flag.String("tf", "", "Terraform type, when the name match is wrong or missing (needs -cfn)")
	flag.Parse()
	if *invPath == "" {
		fail(fmt.Errorf("-inventory is required"))
	}
	b, err := os.ReadFile(*invPath)
	if err != nil {
		fail(err)
	}
	var inv model.Inventory
	if err := json.Unmarshal(b, &inv); err != nil {
		fail(err)
	}

	byType := map[string][]model.Resource{}
	mapped := map[string]string{}
	for _, r := range inv.Resources {
		if r.CloudControl == nil {
			continue
		}
		t := r.CloudControl.TypeName
		if *only != "" && t != *only || *only == "" && describe.Allowlisted(t) {
			continue
		}
		byType[t] = append(byType[t], r)
		if r.TFType != "" {
			mapped[t] = r.TFType
		}
	}
	if len(byType) == 0 {
		fail(fmt.Errorf("no described resources to draft in %s", *invPath))
	}

	for _, cfn := range slices.Sorted(maps.Keys(byType)) {
		tf := mapped[cfn]
		if *tfOverride != "" {
			tf = *tfOverride
		}
		if tf == "" {
			var ok bool
			if tf, ok = describe.GuessTFType(cfn); !ok {
				fmt.Printf("%s (%d resources): no Terraform type matches by name; rerun with -cfn %s -tf <type>\n\n", cfn, len(byType[cfn]), cfn)
				continue
			}
		}
		d, err := describe.DraftFor(byType[cfn], cfn, tf)
		if err != nil {
			fmt.Printf("%s -> %s: %v\n\n", cfn, tf, err)
			continue
		}
		report(d)
	}
}

func report(d describe.Draft) {
	fmt.Printf("%s -> %s (%d resources)\n", d.CFNType, d.TFType, d.Resources)
	if len(d.MissingRequired) > 0 {
		fmt.Printf("  BLOCKS emitting, required but unfilled: %s\n", counts(d.MissingRequired))
	}
	fmt.Printf("  filled:          %s\n", counts(d.Filled))
	fmt.Printf("  unfilled:        %s\n", strings.Join(d.Unfilled, " "))
	fmt.Printf("  no attribute:    %s\n", counts(d.Dropped))
	if len(d.ShapeMismatch) > 0 {
		fmt.Printf("  shape mismatch:  %s  (attribute exists, value needs reshaping in code)\n", counts(d.ShapeMismatch))
	}
	fmt.Printf("  draft entry (check the import ID in the provider docs, then make ccplan):\n%s\n", d.Entry())
}

func counts(m map[string]int) string {
	var out []string
	for _, k := range slices.Sorted(maps.Keys(m)) {
		out = append(out, fmt.Sprintf("%s(%d)", k, m[k]))
	}
	if len(out) == 0 {
		return "-"
	}
	return strings.Join(out, " ")
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "ccdraft:", err)
	os.Exit(1)
}
