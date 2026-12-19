package discover

import (
	"context"
	"errors"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	rgttypes "github.com/aws/aws-sdk-go-v2/service/resourcegroupstaggingapi/types"

	"github.com/virtualbeck/inherit/model"
)

func TestIsEphemeral(t *testing.T) {
	yes := []model.Resource{
		{Service: "ec2", Type: "snapshot"},
		{Service: "ec2", Type: "image"},
		{Service: "rds", Type: "snapshot"},
		{Service: "backup", Type: "recovery-point"},
		{Service: "ssm", Type: "session"},
		{Service: "ec2", Type: "security-group-rule"},
		{Service: "elasticloadbalancing", Type: "listener-rule"},
		{Service: "application-autoscaling", Type: "scalable-target"},
		{Service: "elasticfilesystem", Type: "access-point"},
	}
	no := []model.Resource{
		{Service: "ec2", Type: "instance"},
		{Service: "ec2", Type: "vpc"},
		{Service: "rds", Type: "db"},
		{Service: "s3", Type: ""},
	}
	for _, r := range yes {
		if !IsEphemeral(r) {
			t.Errorf("%s.%s should be ephemeral", r.Service, r.Type)
		}
	}
	for _, r := range no {
		if IsEphemeral(r) {
			t.Errorf("%s.%s should not be ephemeral", r.Service, r.Type)
		}
	}
}

func TestFilterResourcesExclude(t *testing.T) {
	res := []model.Resource{
		{Service: "cloudformation", Type: "stack"},
		{Service: "cloudformation", Type: "stackset"},
		{Service: "lambda", Type: "function"},
		{Service: "ec2", Type: "snapshot"}, // also ephemeral
	}

	svc, typ := excludeSet([]string{"CloudFormation"})
	kept, excludedHits := filterResources(res, nil, svc, typ, false)
	if excludedHits != 2 {
		t.Errorf("excludedHits = %d, want 2", excludedHits)
	}
	if len(kept) != 1 || kept[0].Service != "lambda" {
		t.Errorf("kept = %+v, want just the lambda function", kept)
	}

	svc, typ = excludeSet(nil)
	kept, excludedHits = filterResources(res, nil, svc, typ, false)
	if excludedHits != 0 {
		t.Errorf("excludedHits = %d, want 0 with no --exclude", excludedHits)
	}
	if len(kept) != 3 {
		t.Errorf("kept = %d resources, want 3 (snapshot dropped as ephemeral)", len(kept))
	}
}

func TestFilterResourcesExcludeByType(t *testing.T) {
	res := []model.Resource{
		{Service: "cloudformation", Type: "stack"},
		{Service: "cloudformation", Type: "stackset"},
	}
	svc, typ := excludeSet([]string{"CloudFormation:StackSet"})
	if len(svc) != 0 {
		t.Fatalf("expected no whole-service entries, got %v", svc)
	}
	kept, excludedHits := filterResources(res, nil, svc, typ, false)
	if excludedHits != 1 {
		t.Errorf("excludedHits = %d, want 1", excludedHits)
	}
	if len(kept) != 1 || kept[0].Type != "stack" {
		t.Errorf("kept = %+v, want just the stack", kept)
	}
}

func TestFilterResourcesServicesAllowlist(t *testing.T) {
	res := []model.Resource{
		{Service: "ec2", Type: "instance"},
		{Service: "s3", Type: "bucket"},
		{Service: "lambda", Type: "function"},
	}
	allow := servicesAllowSet([]string{"EC2", "s3"})
	kept, excludedHits := filterResources(res, allow, nil, nil, false)
	if excludedHits != 1 {
		t.Errorf("excludedHits = %d, want 1", excludedHits)
	}
	if len(kept) != 2 {
		t.Errorf("kept = %d resources, want 2 (ec2 + s3)", len(kept))
	}
	for _, r := range kept {
		if r.Service == "lambda" {
			t.Error("lambda should have been dropped by the --services allowlist")
		}
	}
}

// Interrupted discovery is an error, not a smaller inventory.
func TestSweepReportsCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	cfg := aws.Config{
		Region:       "us-east-1",
		Credentials:  credentials.NewStaticCredentialsProvider("AKIDEXAMPLE", "secret", ""),
		BaseEndpoint: aws.String("http://127.0.0.1:1"), // never the network
	}
	_, _, _, err := Sweep(ctx, cfg, Options{Account: "1", Regions: []string{"us-east-1", "us-west-2"}})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("want context.Canceled, got %v", err)
	}
}

// Resources nested under a Connect instance carry their own kind; the ID becomes the provider's instance_id:sub_id import form.
func TestToResourceSplitsConnectSubResources(t *testing.T) {
	cases := map[string][2]string{
		"arn:aws:connect:us-east-1:111111111111:instance/inst-1":                           {"instance", "inst-1"},
		"arn:aws:connect:us-east-1:111111111111:instance/inst-1/agent/user-1":              {"agent", "inst-1:user-1"},
		"arn:aws:connect:us-east-1:111111111111:instance/inst-1/evaluation-form/form-1":    {"evaluation-form", "inst-1:form-1"},
		"arn:aws:connect:us-east-1:111111111111:instance/inst-1/contact-evaluation/eval-1": {"contact-evaluation", "inst-1:eval-1"},
	}
	for arn, want := range cases {
		r, ok := toResource(rgttypes.ResourceTagMapping{ResourceARN: aws.String(arn)})
		if !ok || r.Type != want[0] || r.ID != want[1] {
			t.Errorf("%s: type %q id %q, want %q %q", arn, r.Type, r.ID, want[0], want[1])
		}
	}
}

// A contact evaluation scores one customer contact: runtime data, not configuration.
func TestConnectContactEvaluationIsEphemeral(t *testing.T) {
	if !IsEphemeral(model.Resource{Service: "connect", Type: "contact-evaluation"}) {
		t.Error("connect.contact-evaluation should be ephemeral")
	}
	if IsEphemeral(model.Resource{Service: "connect", Type: "evaluation-form"}) {
		t.Error("connect.evaluation-form is configuration, not ephemeral")
	}
}

func TestECSTaskIsEphemeralButNotItsDefinition(t *testing.T) {
	res := []model.Resource{
		{Service: "ecs", Type: "task"},
		{Service: "ecs", Type: "task-definition"},
		{Service: "ecs", Type: "service"},
		{Service: "ecs", Type: "cluster"},
	}

	kept, _ := filterResources(res, nil, nil, nil, false)
	if len(kept) != 3 {
		t.Fatalf("kept = %+v, want everything but the task", kept)
	}
	for _, r := range kept {
		if r.Type == "task" {
			t.Errorf("ecs.task should be dropped by default")
		}
	}

	kept, _ = filterResources(res, nil, nil, nil, true)
	if len(kept) != 4 {
		t.Errorf("kept = %d resources, want 4 with IncludeEphemeral", len(kept))
	}
}
