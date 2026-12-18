package describe

import (
	"reflect"
	"testing"

	"github.com/virtualbeck/inherit/model"
)

func TestGuessTFTypeMatchesByName(t *testing.T) {
	for cfn, want := range map[string]string{
		"AWS::Lightsail::Instance":  "aws_lightsail_instance",
		"AWS::KinesisVideo::Stream": "aws_kinesis_video_stream",
	} {
		if got, ok := GuessTFType(cfn); !ok || got != want {
			t.Errorf("GuessTFType(%s) = %q, %v; want %q", cfn, got, ok, want)
		}
	}
	if got, ok := GuessTFType("AWS::Nope::Thing"); ok {
		t.Errorf("GuessTFType(AWS::Nope::Thing) = %q", got)
	}
}

func stream(arn, id string, props map[string]any) model.Resource {
	return described("kinesisvideo", "stream", arn, "AWS::KinesisVideo::Stream", id, props)
}

func TestDraftReportsFilledMissingAndDroppedWithRenameSuggestions(t *testing.T) {
	a := "arn:aws:kinesisvideo:us-east-1:111111111111:stream/cam/1"
	b := "arn:aws:kinesisvideo:us-east-1:111111111111:stream/door/2"
	res := []model.Resource{
		stream(a, a, map[string]any{"Name": "cam", "DataRetentionInHours": float64(24), "MediaTypeName": "video/h264", "Arn": a,
			"StreamStorageConfiguration": map[string]any{"DefaultStorageTier": "HOT"}}),
		stream(b, b, map[string]any{"DataRetentionInHours": float64(0), "Arn": b}),
	}

	d, err := DraftFor(res, "AWS::KinesisVideo::Stream", "aws_kinesis_video_stream")
	if err != nil {
		t.Fatal(err)
	}

	if d.Resources != 2 || !d.ImportByARN {
		t.Errorf("resources = %d, import by ARN = %v", d.Resources, d.ImportByARN)
	}
	if !reflect.DeepEqual(d.MissingRequired, map[string]int{"name": 1}) {
		t.Errorf("missing required = %v", d.MissingRequired)
	}
	if d.Filled["name"] != 1 || d.Filled["data_retention_in_hours"] != 2 {
		t.Errorf("filled = %v", d.Filled)
	}
	if !reflect.DeepEqual(d.Dropped, map[string]int{"MediaTypeName": 1, "StreamStorageConfiguration": 1}) {
		t.Errorf("dropped = %v; computed attributes such as Arn are expected drops", d.Dropped)
	}
	if !reflect.DeepEqual(d.Renames, map[string]string{"media_type_name": "media_type"}) {
		t.Errorf("renames = %v", d.Renames)
	}
}

func TestDraftEntryIsReadyToPaste(t *testing.T) {
	d := Draft{CFNType: "AWS::KinesisVideo::Stream", TFType: "aws_kinesis_video_stream", ImportByARN: true,
		Renames: map[string]string{"media_type_name": "media_type"}}
	want := `	"AWS::KinesisVideo::Stream": {
		TFType:   "aws_kinesis_video_stream",
		ImportID: func(r model.Resource) string { return r.ARN },
		Renames:  map[string]string{"media_type_name": "media_type"},
	},
`
	if got := d.Entry(); got != want {
		t.Errorf("entry:\n%s\nwant:\n%s", got, want)
	}
}

func TestRenamesAreOnlySuggestedBetweenValuesOfTheSameKind(t *testing.T) {
	a := "arn:aws:kinesisvideo:us-east-1:111111111111:stream/cam/1"
	res := []model.Resource{stream(a, a, map[string]any{"Name": "cam", "DeviceNameConfig": map[string]any{"Enabled": false}})}

	d, err := DraftFor(res, "AWS::KinesisVideo::Stream", "aws_kinesis_video_stream")
	if err != nil {
		t.Fatal(err)
	}

	if len(d.Renames) != 0 {
		t.Errorf("suggested %v: an object can't become the string device_name", d.Renames)
	}
}
