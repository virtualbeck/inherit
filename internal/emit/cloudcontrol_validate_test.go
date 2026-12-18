package emit

import (
	"os"
	"os/exec"
	"testing"

	"github.com/virtualbeck/inherit/internal/describe"
	"github.com/virtualbeck/inherit/internal/redact"
	"github.com/virtualbeck/inherit/model"
)

// Made-up descriptions, shaped like Cloud Control's; every allowlisted type needs one.
var cloudControlFixtures = map[string]model.Resource{
	"aws_lightsail_instance": {
		ARN: "arn:aws:lightsail:us-east-1:123456789012:Instance/0b8e2f6a-1111-2222-3333-444455556666", Service: "lightsail", Type: "Instance", Region: "us-east-1",
		Tags: map[string]string{"env": "dev"},
		CloudControl: &model.CloudControlConfig{TypeName: "AWS::Lightsail::Instance", Identifier: "web-1", Properties: map[string]any{
			"InstanceName": "web-1", "AvailabilityZone": "us-east-1a", "BlueprintId": "wordpress", "BundleId": "medium_2_0",
			"KeyPairName": "default-key", "UserData": "#!/bin/sh\necho hi", "AddOns": []any{}, "PrivateIpAddress": "10.0.0.5",
			"Hardware": map[string]any{"CpuCount": float64(2), "RamSizeInGb": float64(4)},
		}},
	},
	"aws_kinesis_video_stream": {
		ARN: "arn:aws:kinesisvideo:us-east-1:123456789012:stream/cam/1700000000000", Service: "kinesisvideo", Type: "stream", Region: "us-east-1",
		CloudControl: &model.CloudControlConfig{TypeName: "AWS::KinesisVideo::Stream", Identifier: "cam", Properties: map[string]any{
			"Name": "cam", "DataRetentionInHours": float64(24), "DeviceName": "door", "MediaType": "video/h264",
			"KmsKeyId": "arn:aws:kms:us-east-1:123456789012:key/example", "StreamStorageConfiguration": map[string]any{"DefaultStorageTier": "HOT"},
		}},
	},
	"aws_ec2_network_insights_access_scope": {
		ARN: "arn:aws:ec2:us-east-1:123456789012:network-insights-access-scope/nis-0123456789abcdef0", Service: "ec2", Type: "network-insights-access-scope", Region: "us-east-1",
		CloudControl: &model.CloudControlConfig{TypeName: "AWS::EC2::NetworkInsightsAccessScope", Identifier: "nis-0123456789abcdef0", Properties: map[string]any{
			"NetworkInsightsAccessScopeId": "nis-0123456789abcdef0", "CreatedDate": "2026-01-01T00:00:00.000Z",
			"MatchPaths": []any{map[string]any{
				"Source":      map[string]any{"ResourceStatement": map[string]any{"ResourceTypes": []any{"AWS::EC2::InternetGateway"}}},
				"Destination": map[string]any{"ResourceStatement": map[string]any{"ResourceTypes": []any{"AWS::EC2::Instance"}}},
			}},
		}},
	},
	"aws_transfer_workflow": {
		ARN: "arn:aws:transfer:us-east-1:123456789012:workflow/w-0123456789abcdef0", Service: "transfer", Type: "workflow", Region: "us-east-1",
		CloudControl: &model.CloudControlConfig{TypeName: "AWS::Transfer::Workflow", Identifier: "w-0123456789abcdef0", Properties: map[string]any{
			"WorkflowId": "w-0123456789abcdef0", "Description": "tag uploads",
			"Steps": []any{map[string]any{"Type": "TAG", "TagStepDetails": map[string]any{
				"Name": "tag", "Tags": []any{map[string]any{"Key": "src", "Value": "sftp"}}, "SourceFileLocation": "${original.file}"}}},
		}},
	},
	"aws_resourcegroups_group": {
		ARN: "arn:aws:resource-groups:us-east-1:123456789012:group/patch", Service: "resource-groups", Type: "group", Region: "us-east-1",
		CloudControl: &model.CloudControlConfig{TypeName: "AWS::ResourceGroups::Group", Identifier: "patch", Properties: map[string]any{
			"Name": "patch", "ResourceQuery": map[string]any{"Type": "TAG_FILTERS_1_0", "Query": map[string]any{
				"ResourceTypeFilters": []any{"AWS::EC2::Instance"}, "TagFilters": []any{map[string]any{"Key": "Patch Group", "Values": []any{}}}}},
		}},
	},
}

func TestCloudControlAllowlistValidates(t *testing.T) {
	inv := model.Inventory{Account: "123456789012", Regions: []string{"us-east-1"}}
	for _, tf := range describe.EmittableTFTypes() {
		r, ok := cloudControlFixtures[tf]
		if !ok {
			t.Errorf("%s is allowlisted but has no fixture here", tf)
			continue
		}
		inv.Resources = append(inv.Resources, r)
	}
	st := describe.Hydrate(&inv)
	for _, e := range st.Errors {
		t.Error(e)
	}
	redact.Split(&inv)
	for _, r := range inv.Resources {
		if r.TFType == "" {
			t.Errorf("%s: fixture not emitted", r.CloudControl.TypeName)
		}
	}

	if os.Getenv("INHERIT_INTEGRATION") == "" {
		t.Skip("set INHERIT_INTEGRATION=1 to run tofu validate")
	}
	bin, err := exec.LookPath("tofu")
	if err != nil {
		if bin, err = exec.LookPath("terraform"); err != nil {
			t.Skip("no tofu/terraform on PATH")
		}
	}
	dir := t.TempDir()
	if _, err := Write(inv, dir, Options{}); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"init", "-backend=false", "-input=false", "-no-color"}, {"validate", "-no-color"}} {
		cmd := exec.Command(bin, args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "AWS_ACCESS_KEY_ID=x", "AWS_SECRET_ACCESS_KEY=x", "AWS_REGION=us-east-1")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%s %v:\n%s", bin, args, out)
		}
	}
}
