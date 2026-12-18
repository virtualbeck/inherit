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
