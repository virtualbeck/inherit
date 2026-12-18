// Command ccplan is the gate for the Cloud Control allowlist: it rebuilds the
// config of every described resource of an allowlisted type from a scan's
// inventory.json, generates a project of just those resources and runs a
// read-only tofu plan. It fails on any plan error, create, delete or replace.
//
//	AWS_PROFILE=... go run ./internal/describe/ccplan -inventory inherit-<account>/inventory.json
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"

	"github.com/virtualbeck/inherit/internal/describe"
	"github.com/virtualbeck/inherit/model"
)

type planJSON struct {
	ResourceChanges []struct {
		Type   string `json:"type"`
		Change struct {
			Actions []string       `json:"actions"`
			Before  map[string]any `json:"before"`
			After   map[string]any `json:"after"`
		} `json:"change"`
	} `json:"resource_changes"`
}

func main() {
	invPath := flag.String("inventory", "", "inventory.json from a scan")
	out := flag.String("out", "", "project directory to write (default: a new temp dir)")
	inherit := flag.String("inherit", "bin/inherit", "inherit binary, for generate")
	tf := flag.String("tf", "tofu", "tofu or terraform")
	flag.Parse()
	if *invPath == "" {
		fail(fmt.Errorf("-inventory is required"))
	}
	bin, err := exec.LookPath(*inherit)
	must(err)
	if *inherit, err = filepath.Abs(bin); err != nil {
		fail(err)
	}

	b, err := os.ReadFile(*invPath)
	must(err)
	var inv model.Inventory
	must(json.Unmarshal(b, &inv))
	var kept []model.Resource
	for _, r := range inv.Resources {
		if r.CloudControl == nil {
			continue
		}
		r.TFType, r.Config, r.ImportID = "", nil, ""
		kept = append(kept, r)
	}
	inv.Resources = kept
	st := describe.Hydrate(&inv)
	for _, e := range st.Errors {
		fmt.Fprintln(os.Stderr, "!", e)
	}
	inv.Resources = slices.DeleteFunc(inv.Resources, func(r model.Resource) bool { return r.TFType == "" })
	if len(inv.Resources) == 0 {
		fail(fmt.Errorf("no described resource of an allowlisted type in %s", *invPath))
	}

	dir := *out
	if dir == "" {
		dir, err = os.MkdirTemp("", "ccplan-")
		must(err)
	}
	must(os.MkdirAll(dir, 0o755))
	b, err = json.MarshalIndent(inv, "", "  ")
	must(err)
	must(os.WriteFile(filepath.Join(dir, "inventory.json"), b, 0o644))
	run(dir, *inherit, "generate", ".", "--for-each=false")
	run(dir, *tf, "init", "-input=false", "-no-color")
	run(dir, *tf, "plan", "-input=false", "-no-color", "-out=ccplan.bin")
	show := exec.Command(*tf, "show", "-json", "ccplan.bin")
	show.Dir = dir
	pj, err := show.Output()
	must(err)
	var plan planJSON
	must(json.Unmarshal(pj, &plan))

	type tally struct{ imports, updates, bad int }
	byType := map[string]*tally{}
	changed := map[string]map[string]int{}
	for _, rc := range plan.ResourceChanges {
		t := byType[rc.Type]
		if t == nil {
			t = &tally{}
			byType[rc.Type] = t
			changed[rc.Type] = map[string]int{}
		}
		switch a := strings.Join(rc.Change.Actions, "+"); a {
		case "no-op":
			t.imports++
		case "update":
			t.updates++
			for k, v := range rc.Change.After {
				if !jsonEqual(v, rc.Change.Before[k]) {
					changed[rc.Type][k]++
				}
			}
		default:
			t.bad++
			changed[rc.Type][a]++
		}
	}
	fmt.Printf("project: %s\n%-28s %7s %7s %7s  changed attributes\n", dir, "type", "clean", "update", "BAD")
	failed := false
	for _, tfType := range slices.Sorted(maps.Keys(byType)) {
		t := byType[tfType]
		failed = failed || t.bad > 0
		var attrs []string
		for k, n := range changed[tfType] {
			attrs = append(attrs, fmt.Sprintf("%s(%d)", k, n))
		}
		slices.Sort(attrs)
		fmt.Printf("%-28s %7d %7d %7d  %s\n", tfType, t.imports, t.updates, t.bad, strings.Join(attrs, " "))
	}
	if failed {
		fail(fmt.Errorf("creates, deletes or replacements in the plan: the type is not ready for the allowlist"))
	}
}

func jsonEqual(a, b any) bool {
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return string(x) == string(y)
}

func run(dir, name string, args ...string) {
	cmd := exec.Command(name, args...)
	cmd.Dir = dir
	if outb, err := cmd.CombinedOutput(); err != nil {
		fmt.Fprintf(os.Stderr, "%s\n", outb)
		fail(fmt.Errorf("%s %s: %w", name, strings.Join(args, " "), err))
	}
}

func must(err error) {
	if err != nil {
		fail(err)
	}
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "ccplan:", err)
	os.Exit(1)
}
