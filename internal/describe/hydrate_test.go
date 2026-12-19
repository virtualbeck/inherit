package describe

import (
	"reflect"
	"testing"

	"github.com/virtualbeck/inherit/model"
)

func described(service, typ, arn, cfnType, id string, props map[string]any) model.Resource {
	return model.Resource{ARN: arn, Service: service, Type: typ, Region: "us-east-1",
		CloudControl: &model.CloudControlConfig{TypeName: cfnType, Identifier: id, Properties: props}}
}

func TestALightsailInstanceBecomesAnImportableResource(t *testing.T) {
	arn := "arn:aws:lightsail:us-east-1:111111111111:Instance/0b8e2f6a-1111-2222-3333-444455556666"
	inv := &model.Inventory{Resources: []model.Resource{described("lightsail", "Instance", arn, "AWS::Lightsail::Instance", "web-1", map[string]any{
		"InstanceName": "web-1", "AvailabilityZone": "us-east-1a", "BlueprintId": "wordpress", "BundleId": "medium_2_0",
		"KeyPairName": "default-key", "AddOns": []any{}, "InstanceArn": arn, "PrivateIpAddress": "10.0.0.5",
		"Hardware": map[string]any{"CpuCount": float64(2)}, "Tags": []any{map[string]any{"Key": "env", "Value": "dev"}},
	})}}
	inv.Resources[0].Tags = map[string]string{"env": "dev"}

	st := Hydrate(inv)

	r := inv.Resources[0]
	want := map[string]any{"name": "web-1", "availability_zone": "us-east-1a", "blueprint_id": "wordpress",
		"bundle_id": "medium_2_0", "key_pair_name": "default-key", "tags": map[string]string{"env": "dev"}}
	if r.TFType != "aws_lightsail_instance" || r.ImportID != "web-1" || !reflect.DeepEqual(r.Config, want) {
		t.Errorf("got %s %q %#v", r.TFType, r.ImportID, r.Config)
	}
	if st.Hydrated["aws_lightsail_instance"] != 1 {
		t.Errorf("stats = %+v", st)
	}
}

func TestAKinesisVideoStreamImportsByARN(t *testing.T) {
	arn := "arn:aws:kinesisvideo:us-east-1:111111111111:stream/cam/1700000000000"
	inv := &model.Inventory{Resources: []model.Resource{described("kinesisvideo", "stream", arn, "AWS::KinesisVideo::Stream", "cam", map[string]any{
		"Arn": arn, "Name": "cam", "DataRetentionInHours": float64(24), "DeviceName": "door", "MediaType": "video/h264",
		"KmsKeyId": "arn:aws:kms:us-east-1:111111111111:key/example", "StreamStorageConfiguration": map[string]any{"DefaultStorageTier": "HOT"},
	})}}

	Hydrate(inv)

	r := inv.Resources[0]
	want := map[string]any{"name": "cam", "data_retention_in_hours": float64(24), "device_name": "door",
		"media_type": "video/h264", "kms_key_id": "arn:aws:kms:us-east-1:111111111111:key/example"}
	if r.TFType != "aws_kinesis_video_stream" || r.ImportID != arn || !reflect.DeepEqual(r.Config, want) {
		t.Errorf("got %s %q %#v", r.TFType, r.ImportID, r.Config)
	}
}

func TestShapesNoRealPlanHasCheckedStayDescribedOnly(t *testing.T) {
	inv := &model.Inventory{Resources: []model.Resource{described("lightsail", "Instance", "arn:aws:lightsail:us-east-1:111111111111:Instance/x", "AWS::Lightsail::Instance", "web-2", map[string]any{
		"InstanceName": "web-2", "AvailabilityZone": "us-east-1a", "BlueprintId": "wordpress", "BundleId": "medium_2_0",
		"AddOns": []any{map[string]any{"AddOnType": "AutoSnapshot"}},
	})}}

	st := Hydrate(inv)

	if r := inv.Resources[0]; r.TFType != "" || r.Config != nil || r.CloudControl == nil {
		t.Errorf("emitted an untested shape: %s %#v", r.TFType, r.Config)
	}
	if st.Unsupported["aws_lightsail_instance"] != 1 {
		t.Errorf("stats = %+v", st)
	}
}

func TestTypesOffTheAllowlistStayDescribedOnly(t *testing.T) {
	inv := &model.Inventory{Resources: []model.Resource{described("rekognition", "collection", "arn:aws:rekognition:us-east-1:111111111111:collection/c", "AWS::Rekognition::Collection", "c", map[string]any{"CollectionId": "c"})}}

	Hydrate(inv)

	if r := inv.Resources[0]; r.TFType != "" || r.Config != nil {
		t.Errorf("emitted a type off the allowlist: %s", r.TFType)
	}
}

func TestEveryAllowlistedTypeIsInTheSchemaAndTheSnapshot(t *testing.T) {
	for cfn, e := range allowlist {
		if !inSnapshot(cfn) {
			t.Errorf("%s: not in cfntypes.txt", cfn)
		}
		if _, err := schemaBlock(e.TFType); err != nil {
			t.Errorf("%s: %v", e.TFType, err)
		}
		if e.ImportID == nil {
			t.Errorf("%s: no import ID", cfn)
		}
	}
}

func TestGenericRules(t *testing.T) {
	block, err := schemaBlock("aws_cloudwatch_event_rule")
	if err != nil {
		t.Fatal(err)
	}
	got := generalize(map[string]any{
		"RuleConfig":   map[string]any{"Description": "d"},
		"RuleName":     "r",
		"EventPattern": map[string]any{"source": []any{"aws.ec2"}},
	}, "AWS::Events::Rule", block)
	if got["Description"] != "d" || got["Name"] != "r" || got["EventPattern"] != `{"source":["aws.ec2"]}` {
		t.Errorf("generalize = %#v", got)
	}
}

func TestAMappedTypeAwaitingAHydratorIsEmittedFromItsDescription(t *testing.T) {
	r := described("kinesisvideo", "stream", "arn:aws:kinesisvideo:us-east-1:111111111111:stream/cam/1", "AWS::KinesisVideo::Stream", "cam", map[string]any{"Name": "cam"})
	r.TFType = "aws_kinesis_video_stream"
	inv := &model.Inventory{Resources: []model.Resource{r}}

	Hydrate(inv)

	if got := inv.Resources[0]; got.Config["name"] != "cam" || got.ImportID == "" {
		t.Errorf("not emitted: %#v", got)
	}
}

func TestADescriptionNeverOverridesAnotherTerraformType(t *testing.T) {
	r := described("kinesisvideo", "stream", "arn:aws:kinesisvideo:us-east-1:111111111111:stream/cam/1", "AWS::KinesisVideo::Stream", "cam", map[string]any{"Name": "cam"})
	r.TFType = "aws_something_else"
	inv := &model.Inventory{Resources: []model.Resource{r}}

	Hydrate(inv)

	if got := inv.Resources[0]; got.TFType != "aws_something_else" || got.Config != nil {
		t.Errorf("retyped: %#v", got)
	}
}

func TestAResourceGroupQueryBecomesJSONText(t *testing.T) {
	arn := "arn:aws:resource-groups:us-east-1:111111111111:group/patch"
	inv := &model.Inventory{Resources: []model.Resource{described("resource-groups", "group", arn, "AWS::ResourceGroups::Group", "patch", map[string]any{
		"Arn": arn, "Name": "patch",
		"ResourceQuery": map[string]any{"Type": "TAG_FILTERS_1_0", "Query": map[string]any{"ResourceTypeFilters": []any{"AWS::EC2::Instance"}}},
	})}}

	Hydrate(inv)

	r := inv.Resources[0]
	want := map[string]any{"name": "patch", "resource_query": []any{map[string]any{"type": "TAG_FILTERS_1_0", "query": `{"ResourceTypeFilters":["AWS::EC2::Instance"]}`}}}
	if r.TFType != "aws_resourcegroups_group" || r.ImportID != "patch" || !reflect.DeepEqual(r.Config, want) {
		t.Errorf("got %s %q %#v", r.TFType, r.ImportID, r.Config)
	}
}
