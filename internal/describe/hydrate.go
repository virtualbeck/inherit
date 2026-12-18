package describe

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/virtualbeck/inherit/internal/hydrate"
	"github.com/virtualbeck/inherit/internal/nameconv"
	"github.com/virtualbeck/inherit/model"
	"github.com/virtualbeck/inherit/tfschema"
)

// emittable is a CloudFormation type whose Cloud Control description becomes Terraform config; each one has passed a real plan (docs/CLOUDCONTROL.md).
type emittable struct {
	TFType   string
	ImportID func(r model.Resource) string
	// Renames maps a snake-cased property name to its Terraform attribute.
	Renames map[string]string
	// Supports is false for property shapes no real plan has checked yet.
	Supports func(props map[string]any) bool
	// Shape rewrites properties in place for a nested value generalize can't reach.
	Shape func(props map[string]any)
}

var allowlist = map[string]emittable{
	"AWS::EC2::NetworkInsightsAccessScope": {
		TFType:   "aws_ec2_network_insights_access_scope",
		ImportID: func(r model.Resource) string { return r.CloudControl.Identifier },
	},
	"AWS::Transfer::Workflow": {
		TFType:   "aws_transfer_workflow",
		ImportID: func(r model.Resource) string { return r.CloudControl.Identifier },
	},
	"AWS::ResourceGroups::Group": {
		TFType:   "aws_resourcegroups_group",
		ImportID: func(r model.Resource) string { return r.CloudControl.Identifier },
		Shape: func(props map[string]any) {
			rq, _ := props["ResourceQuery"].(map[string]any)
			if q, ok := rq["Query"].(map[string]any); ok {
				b, _ := json.Marshal(q)
				rq["Query"] = string(b)
			}
		},
	},
	"AWS::Lightsail::Instance": {
		TFType:   "aws_lightsail_instance",
		ImportID: func(r model.Resource) string { return r.CloudControl.Identifier },
		Supports: func(props map[string]any) bool {
			addOns, _ := props["AddOns"].([]any)
			return len(addOns) == 0
		},
	},
	"AWS::KinesisVideo::Stream": {
		TFType:   "aws_kinesis_video_stream",
		ImportID: func(r model.Resource) string { return r.ARN },
	},
}

// Allowlisted says whether a CloudFormation type is emitted from its description.
func Allowlisted(cfnType string) bool {
	_, ok := allowlist[cfnType]
	return ok
}

// EmittableTFTypes lists the Terraform types the allowlist can produce.
func EmittableTFTypes() []string {
	var out []string
	for _, e := range allowlist {
		out = append(out, e.TFType)
	}
	slices.Sort(out)
	return out
}

// HydrateStats counts by Terraform type.
type HydrateStats struct {
	Hydrated    map[string]int
	Unsupported map[string]int
	Errors      []error
}

// Hydrate turns described resources of allowlisted types into Terraform config; the raw description stays alongside it.
func Hydrate(inv *model.Inventory) HydrateStats {
	st := HydrateStats{Hydrated: map[string]int{}, Unsupported: map[string]int{}}
	for i := range inv.Resources {
		r := &inv.Resources[i]
		if r.CloudControl == nil || r.Config != nil {
			continue
		}
		e, ok := allowlist[r.CloudControl.TypeName]
		if !ok || (r.TFType != "" && r.TFType != e.TFType) {
			continue
		}
		if e.Supports != nil && !e.Supports(r.CloudControl.Properties) {
			st.Unsupported[e.TFType]++
			continue
		}
		cfg, err := configFor(*r, e)
		if err != nil {
			st.Errors = append(st.Errors, fmt.Errorf("%s %s: %w", e.TFType, r.ARN, err))
			continue
		}
		r.TFType, r.Config, r.ImportID = e.TFType, cfg, e.ImportID(*r)
		st.Hydrated[e.TFType]++
	}
	return st
}

func configFor(r model.Resource, e emittable) (map[string]any, error) {
	block, err := schemaBlock(e.TFType)
	if err != nil {
		return nil, err
	}
	// generalize rewrites its input; the inventory keeps the raw properties.
	b, err := json.Marshal(r.CloudControl.Properties)
	if err != nil {
		return nil, err
	}
	var props map[string]any
	if err := json.Unmarshal(b, &props); err != nil {
		return nil, err
	}
	if e.Shape != nil {
		e.Shape(props)
	}
	cfg, err := hydrate.Generic(generalize(props, r.CloudControl.TypeName, block), block, e.Renames)
	if err != nil {
		return nil, err
	}
	if _, ok := block.Attr("tags"); ok && len(r.Tags) > 0 {
		cfg["tags"] = r.Tags
	}
	return cfg, nil
}

func schemaBlock(tfType string) (*tfschema.Block, error) {
	sch, err := tfschema.Load()
	if err != nil {
		return nil, err
	}
	b, ok := sch.Resource(tfType)
	if !ok {
		return nil, fmt.Errorf("%s: not in the provider schema", tfType)
	}
	return b, nil
}

func inSnapshot(cfnType string) bool {
	return slices.Contains(strings.Fields(cfnTypesFile), cfnType)
}

// generalize applies CloudFormation-to-Terraform naming rules that hold across types:
// <Type>Config is unwrapped, <Type>Name becomes Name, <attr>Document becomes <attr>,
// and an object bound for a string attribute becomes its JSON.
func generalize(props map[string]any, cfnType string, block *tfschema.Block) map[string]any {
	last := cfnType[strings.LastIndex(cfnType, ":")+1:]
	if inner, ok := props[last+"Config"].(map[string]any); ok {
		delete(props, last+"Config")
		for k, v := range inner {
			props[k] = v
		}
	}
	_, hasName := block.Attr("name")
	out := map[string]any{}
	for k, v := range props {
		if hasName && props["Name"] == nil && k != "Name" && strings.HasSuffix(k, "Name") && strings.HasSuffix(last, strings.TrimSuffix(k, "Name")) {
			k = "Name"
		}
		if base := strings.TrimSuffix(k, "Document"); base != k {
			if _, ok := block.Attr(nameconv.Snake(base)); ok {
				k = base
			}
		}
		if a, ok := block.Attr(nameconv.Snake(k)); ok && a.Nested == nil && !a.IsMap() {
			if m, isObj := v.(map[string]any); isObj {
				b, _ := json.Marshal(m)
				v = string(b)
			}
		}
		out[k] = v
	}
	return out
}
