package describe

import (
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/virtualbeck/inherit/internal/hydrate"
	"github.com/virtualbeck/inherit/internal/nameconv"
	"github.com/virtualbeck/inherit/model"
	"github.com/virtualbeck/inherit/tfschema"
)

// Draft is what the generic rules make of one CloudFormation type's recorded descriptions: the starting point for an allowlist entry.
type Draft struct {
	CFNType, TFType string
	Resources       int
	// MissingRequired counts resources lacking each required attribute; any entry blocks emitting.
	MissingRequired map[string]int
	Filled          map[string]int
	// Unfilled lists settable attributes no resource filled.
	Unfilled []string
	// Dropped counts properties with no attribute of that name.
	Dropped map[string]int
	// ShapeMismatch counts properties whose attribute exists but whose value Generic() could not shape.
	ShapeMismatch map[string]int
	// Renames suggests a Terraform attribute for dropped properties, by shared name parts.
	Renames     map[string]string
	ImportByARN bool
}

// GuessTFType names the Terraform type whose name matches a CloudFormation type's.
func GuessTFType(cfnType string) (string, bool) {
	sch, err := tfschema.Load()
	if err != nil {
		return "", false
	}
	want := squash(strings.TrimPrefix(cfnType, "AWS::"))
	for tf := range sch.Resources {
		if squash(strings.TrimPrefix(tf, "aws_")) == want {
			return tf, true
		}
	}
	return "", false
}

// DraftFor applies the generic rules, with no renames, to resources described as cfnType.
func DraftFor(resources []model.Resource, cfnType, tfType string) (Draft, error) {
	block, err := schemaBlock(tfType)
	if err != nil {
		return Draft{}, err
	}
	d := Draft{CFNType: cfnType, TFType: tfType, MissingRequired: map[string]int{}, Filled: map[string]int{},
		Dropped: map[string]int{}, ShapeMismatch: map[string]int{}, Renames: map[string]string{}, ImportByARN: true}
	complexValue := map[string]bool{}
	for _, r := range resources {
		if r.CloudControl == nil || r.CloudControl.TypeName != cfnType {
			continue
		}
		d.Resources++
		d.ImportByARN = d.ImportByARN && r.CloudControl.Identifier == r.ARN
		b, err := json.Marshal(r.CloudControl.Properties)
		if err != nil {
			return Draft{}, err
		}
		var props map[string]any
		if err := json.Unmarshal(b, &props); err != nil {
			return Draft{}, err
		}
		props = generalize(props, cfnType, block)
		cfg, err := hydrate.Generic(props, block, nil)
		if err != nil {
			return Draft{}, err
		}
		for k := range cfg {
			d.Filled[k]++
		}
		for name, a := range block.Attributes {
			if a.Required && cfg[name] == nil {
				d.MissingRequired[name]++
			}
		}
		for name, bt := range block.BlockTypes {
			if bt.MinItems > 0 && cfg[name] == nil {
				d.MissingRequired[name]++
			}
		}
		for k, v := range props {
			attr := nameconv.Snake(k)
			if attr == "tags" || empty(v) {
				continue
			}
			a, isAttr := block.Attr(attr)
			_, isBlock := block.NestedBlock(attr)
			switch {
			case isAttr && !a.Settable(), attr == "id", attr == "arn":
			case isAttr || isBlock:
				if cfg[attr] == nil {
					d.ShapeMismatch[attr]++
				}
			default:
				d.Dropped[k]++
				_, isMap := v.(map[string]any)
				_, isList := v.([]any)
				complexValue[k] = isMap || isList
			}
		}
	}
	if d.Resources == 0 {
		d.ImportByARN = false
	}
	d.Unfilled = unfilled(block, d.Filled)
	claimed := map[string]bool{}
	sameKind := func(prop, attr string) bool { return complexValue[prop] == complexAttr(block, attr) }
	for _, k := range slices.Sorted(maps.Keys(d.Dropped)) {
		prop := nameconv.Snake(k)
		candidates := slices.DeleteFunc(slices.Clone(d.Unfilled), func(attr string) bool { return !sameKind(k, attr) })
		if best := closest(prop, candidates, claimed); best != "" {
			d.Renames[prop] = best
			claimed[best] = true
		}
	}
	return d, nil
}

// complexAttr is true for attributes that hold objects or lists, and for nested blocks.
func complexAttr(block *tfschema.Block, name string) bool {
	if _, ok := block.NestedBlock(name); ok {
		return true
	}
	a, ok := block.Attr(name)
	if !ok || a.Type == nil {
		return a != nil && a.Nested != nil
	}
	return a.Nested != nil || a.Type.Kind != tfschema.KindString && a.Type.Kind != tfschema.KindNumber && a.Type.Kind != tfschema.KindBool
}

func unfilled(block *tfschema.Block, filled map[string]int) []string {
	var out []string
	for name, a := range block.Attributes {
		if a.Settable() && filled[name] == 0 && name != "id" && name != "region" && name != "tags" && name != "tags_all" {
			out = append(out, name)
		}
	}
	for name := range block.BlockTypes {
		if filled[name] == 0 && name != "timeouts" {
			out = append(out, name)
		}
	}
	slices.Sort(out)
	return out
}

// closest picks the candidate sharing the most snake-case parts with prop, at least half of their union.
func closest(prop string, candidates []string, claimed map[string]bool) string {
	parts := strings.Split(prop, "_")
	best, bestScore := "", 0.5
	for _, c := range candidates {
		if claimed[c] {
			continue
		}
		cp := strings.Split(c, "_")
		common := 0
		for _, p := range parts {
			if slices.Contains(cp, p) {
				common++
			}
		}
		if score := float64(common) / float64(len(parts)+len(cp)-common); score >= bestScore && (score > bestScore || best == "") {
			best, bestScore = c, score
		}
	}
	return best
}

func empty(v any) bool {
	switch t := v.(type) {
	case nil:
		return true
	case string:
		return t == ""
	case map[string]any:
		return len(t) == 0
	case []any:
		return len(t) == 0
	}
	return false
}

// Entry renders the draft as an allowlist entry for hydrate.go.
func (d Draft) Entry() string {
	var b strings.Builder
	fmt.Fprintf(&b, "\t%q: {\n", d.CFNType)
	fmt.Fprintf(&b, "\t\tTFType:   %q,\n", d.TFType)
	if d.ImportByARN {
		b.WriteString("\t\tImportID: func(r model.Resource) string { return r.ARN },\n")
	} else {
		b.WriteString("\t\tImportID: func(r model.Resource) string { return r.CloudControl.Identifier },\n")
	}
	if len(d.Renames) > 0 {
		var pairs []string
		for _, k := range slices.Sorted(maps.Keys(d.Renames)) {
			pairs = append(pairs, fmt.Sprintf("%q: %q", k, d.Renames[k]))
		}
		fmt.Fprintf(&b, "\t\tRenames:  map[string]string{%s},\n", strings.Join(pairs, ", "))
	}
	b.WriteString("\t},\n")
	return b.String()
}
