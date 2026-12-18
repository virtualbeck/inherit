package describe

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/cloudcontrol"
	cctypes "github.com/aws/aws-sdk-go-v2/service/cloudcontrol/types"

	"github.com/virtualbeck/inherit/model"
)

// fakeCC serves canned identifiers and properties per (region, type) and records calls.
type fakeCC struct {
	mu       sync.Mutex
	ids      map[string][]string // region|type -> identifiers
	props    map[string]string   // identifier -> properties JSON
	listErr  map[string]error    // type -> error
	gets     []string
	inFlight map[string]int // region -> concurrent calls
	peak     map[string]int
}

func (f *fakeCC) enter(region string) func() {
	f.mu.Lock()
	f.inFlight[region]++
	if f.inFlight[region] > f.peak[region] {
		f.peak[region] = f.inFlight[region]
	}
	f.mu.Unlock()
	return func() { f.mu.Lock(); f.inFlight[region]--; f.mu.Unlock() }
}

func region(opts []func(*cloudcontrol.Options)) string {
	var o cloudcontrol.Options
	for _, fn := range opts {
		fn(&o)
	}
	return o.Region
}

func (f *fakeCC) ListResources(_ context.Context, in *cloudcontrol.ListResourcesInput, opts ...func(*cloudcontrol.Options)) (*cloudcontrol.ListResourcesOutput, error) {
	r := region(opts)
	defer f.enter(r)()
	if err := f.listErr[aws.ToString(in.TypeName)]; err != nil {
		return nil, err
	}
	out := &cloudcontrol.ListResourcesOutput{}
	for _, id := range f.ids[r+"|"+aws.ToString(in.TypeName)] {
		out.ResourceDescriptions = append(out.ResourceDescriptions, cctypes.ResourceDescription{Identifier: aws.String(id)})
	}
	return out, nil
}

func (f *fakeCC) GetResource(_ context.Context, in *cloudcontrol.GetResourceInput, opts ...func(*cloudcontrol.Options)) (*cloudcontrol.GetResourceOutput, error) {
	r := region(opts)
	defer f.enter(r)()
	f.mu.Lock()
	f.gets = append(f.gets, aws.ToString(in.Identifier))
	f.mu.Unlock()
	id := aws.ToString(in.Identifier)
	return &cloudcontrol.GetResourceOutput{ResourceDescription: &cctypes.ResourceDescription{
		Identifier: in.Identifier, Properties: aws.String(f.props[id]),
	}}, nil
}

func newFake() *fakeCC {
	return &fakeCC{ids: map[string][]string{}, props: map[string]string{}, listErr: map[string]error{}, inFlight: map[string]int{}, peak: map[string]int{}}
}

func TestTypeForMatchesARNServiceAndTypeToACloudFormationType(t *testing.T) {
	cases := map[[2]string]string{
		{"lightsail", "Instance"}:  "AWS::Lightsail::Instance",
		{"kinesisvideo", "stream"}: "AWS::KinesisVideo::Stream",
		{"dms", "cert"}:            "AWS::DMS::Certificate",
	}
	for in, want := range cases {
		if got, ok := TypeFor(in[0], in[1]); !ok || got != want {
			t.Errorf("TypeFor(%q, %q) = %q, %v; want %q", in[0], in[1], got, ok, want)
		}
	}
	for _, in := range [][2]string{{"payments", "payment-instrument"}, {"lightsail", ""}} {
		if got, ok := TypeFor(in[0], in[1]); ok {
			t.Errorf("TypeFor(%q, %q) = %q; want no match", in[0], in[1], got)
		}
	}
}

func TestEveryAliasTargetIsABundledCloudFormationType(t *testing.T) {
	bundled := map[string]bool{}
	for _, name := range strings.Fields(cfnTypesFile) {
		bundled[name] = true
	}
	for arn, target := range arnTypeAliases {
		if !bundled[target] {
			t.Errorf("alias %q targets %q, which is not in cfntypes.txt", arn, target)
		}
	}
}

func TestUnmappedResourcesGetTheirCloudControlProperties(t *testing.T) {
	f := newFake()
	f.ids["us-east-1|AWS::Lightsail::Instance"] = []string{"web-1", "not-in-inventory"}
	f.props["web-1"] = `{"InstanceName":"web-1","BundleId":"nano_3_0"}`
	inv := &model.Inventory{Regions: []string{"us-east-1"}, Resources: []model.Resource{
		{ARN: "arn:aws:lightsail:us-east-1:111111111111:Instance/web-1", Service: "lightsail", Type: "Instance", ID: "web-1", Region: "us-east-1"},
		{ARN: "arn:aws:sqs:us-east-1:111111111111:q", Service: "sqs", TFType: "aws_sqs_queue", Region: "us-east-1", Config: map[string]any{"name": "q"}},
		{ARN: "arn:aws:payments:us-east-1:111111111111:payment-instrument/p", Service: "payments", Type: "payment-instrument", Region: "us-east-1"},
	}}

	st := Unmapped(context.Background(), f, inv)

	got := inv.Resources[0].CloudControl
	if got == nil || got.TypeName != "AWS::Lightsail::Instance" || got.Identifier != "web-1" || got.Properties["BundleId"] != "nano_3_0" {
		t.Fatalf("lightsail instance not described: %+v", got)
	}
	if inv.Resources[1].CloudControl != nil || inv.Resources[2].CloudControl != nil {
		t.Errorf("mapped or CFN-less resources were described")
	}
	if len(f.gets) != 1 {
		t.Errorf("GetResource calls = %v; want only the inventory's resource", f.gets)
	}
	if st.Described["lightsail.Instance"] != 1 || len(st.Errors) != 0 {
		t.Errorf("stats = %+v", st)
	}
}

func TestIdentifiersMatchTheARNOrAWholeSegmentOfItsResourcePath(t *testing.T) {
	r := model.Resource{ARN: "arn:aws:kinesisvideo:us-east-1:111111111111:stream/cam/1700000000000", ID: "cam/1700000000000"}
	for _, id := range []string{r.ARN, "cam/1700000000000", "cam", "1700000000000"} {
		if !matches(r, id) {
			t.Errorf("identifier %q should match %s", id, r.ARN)
		}
	}
	for _, id := range []string{"ca", "700000000000", "stream", "111111111111", "other"} {
		if matches(r, id) {
			t.Errorf("identifier %q should not match %s", id, r.ARN)
		}
	}
}

func TestAnIdentifierAbsentFromTheARNMatchesThroughAnARNProperty(t *testing.T) {
	f := newFake()
	arn := "arn:aws:lightsail:us-east-1:111111111111:Instance/0b8e2f6a-1111-2222-3333-444455556666"
	f.ids["us-east-1|AWS::Lightsail::Instance"] = []string{"untagged-box", "web-1"}
	f.props["untagged-box"] = `{"InstanceName":"untagged-box","InstanceArn":"arn:aws:lightsail:us-east-1:111111111111:Instance/9999"}`
	f.props["web-1"] = `{"InstanceName":"web-1","InstanceArn":"` + arn + `"}`
	inv := &model.Inventory{Regions: []string{"us-east-1"}, Resources: []model.Resource{
		{ARN: arn, Service: "lightsail", Type: "Instance", ID: "0b8e2f6a-1111-2222-3333-444455556666", Region: "us-east-1"},
	}}

	Unmapped(context.Background(), f, inv)

	if got := inv.Resources[0].CloudControl; got == nil || got.Identifier != "web-1" {
		t.Fatalf("not matched through InstanceArn: %+v", got)
	}
}

func TestAListFailureIsReportedAndTheRestStillDescribed(t *testing.T) {
	f := newFake()
	f.listErr["AWS::Lightsail::Instance"] = errors.New("UnsupportedActionException")
	f.ids["us-east-1|AWS::KinesisVideo::Stream"] = []string{"arn:aws:kinesisvideo:us-east-1:111111111111:stream/cam/1"}
	f.props["arn:aws:kinesisvideo:us-east-1:111111111111:stream/cam/1"] = `{"Name":"cam"}`
	inv := &model.Inventory{Regions: []string{"us-east-1"}, Resources: []model.Resource{
		{ARN: "arn:aws:lightsail:us-east-1:111111111111:Instance/web-1", Service: "lightsail", Type: "Instance", ID: "web-1", Region: "us-east-1"},
		{ARN: "arn:aws:kinesisvideo:us-east-1:111111111111:stream/cam/1", Service: "kinesisvideo", Type: "stream", ID: "cam/1", Region: "us-east-1"},
	}}

	st := Unmapped(context.Background(), f, inv)

	if len(st.Errors) != 1 || inv.Resources[1].CloudControl == nil {
		t.Errorf("errors = %v, kinesis described = %v", st.Errors, inv.Resources[1].CloudControl != nil)
	}
}

func TestOneCloudControlCallAtATimePerRegion(t *testing.T) {
	f := newFake()
	inv := &model.Inventory{Regions: []string{"us-east-1", "us-west-2"}}
	for _, reg := range inv.Regions {
		for _, name := range []string{"a", "b", "c"} {
			arn := "arn:aws:lightsail:" + reg + ":111111111111:Instance/" + name
			f.ids[reg+"|AWS::Lightsail::Instance"] = append(f.ids[reg+"|AWS::Lightsail::Instance"], name)
			f.props[name] = `{}`
			inv.Resources = append(inv.Resources, model.Resource{ARN: arn, Service: "lightsail", Type: "Instance", ID: name, Region: reg})
		}
	}

	Unmapped(context.Background(), f, inv)

	for reg, p := range f.peak {
		if p != 1 {
			t.Errorf("%s: %d concurrent Cloud Control calls; want 1", reg, p)
		}
	}
}

func TestResourcesAwaitingAHydratorAreDescribedButFailedHydrationsAreNot(t *testing.T) {
	f := newFake()
	f.ids["us-east-1|AWS::Lightsail::Instance"] = []string{"web-1"}
	f.props["web-1"] = `{"InstanceName":"web-1"}`
	inv := &model.Inventory{Regions: []string{"us-east-1"}, Resources: []model.Resource{
		{ARN: "arn:aws:lightsail:us-east-1:111111111111:Instance/web-1", Service: "lightsail", Type: "Instance", ID: "web-1", Region: "us-east-1", TFType: "aws_lightsail_instance"},
		{ARN: "arn:aws:sqs:us-east-1:111111111111:q", Service: "sqs", Type: "", ID: "q", Region: "us-east-1", TFType: "aws_sqs_queue"},
	}}

	Unmapped(context.Background(), f, inv)

	if inv.Resources[0].CloudControl == nil {
		t.Error("a mapped type with no hydrator was not described")
	}
	if inv.Resources[1].CloudControl != nil {
		t.Error("a resource whose hydrator failed was described")
	}
}
