package hydrate

import (
	"errors"
	"reflect"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/connect"
	connecttypes "github.com/aws/aws-sdk-go-v2/service/connect/types"
	"github.com/aws/aws-sdk-go-v2/service/lexmodelsv2"
	lextypes "github.com/aws/aws-sdk-go-v2/service/lexmodelsv2/types"

	"github.com/virtualbeck/inherit/model"
)

func TestConnectAndLexResolve(t *testing.T) {
	for arn, want := range map[[2]string]string{
		{"connect", "instance"}: "aws_connect_instance",
		{"connect", "agent"}:    "aws_connect_user",
		{"lex", "bot"}:          "aws_lexv2models_bot",
	} {
		if got := ResolveTFType(model.Resource{Service: arn[0], Type: arn[1]}); got != want {
			t.Errorf("%v resolves to %q, want %q", arn, got, want)
		}
		if _, ok := registry[want]; !ok {
			t.Errorf("%s has no hydrator", want)
		}
	}
}

func TestConnectInstanceConfig(t *testing.T) {
	in := connecttypes.Instance{
		IdentityManagementType: connecttypes.DirectoryTypeConnectManaged,
		InboundCallsEnabled:    aws.Bool(true), OutboundCallsEnabled: aws.Bool(false),
		InstanceAlias: aws.String("support-center"),
	}
	attrs := []connecttypes.Attribute{
		{AttributeType: connecttypes.InstanceAttributeTypeContactflowLogs, Value: aws.String("true")},
		{AttributeType: connecttypes.InstanceAttributeTypeContactLens, Value: aws.String("false")},
		{AttributeType: connecttypes.InstanceAttributeTypeEarlyMedia, Value: aws.String("true")},
		{AttributeType: connecttypes.InstanceAttributeTypeMultiPartyConference, Value: aws.String("false")},
		{AttributeType: connecttypes.InstanceAttributeTypeAutoResolveBestVoices, Value: aws.String("true")},
		{AttributeType: connecttypes.InstanceAttributeTypeHighVolumeOutbound, Value: aws.String("true")},
	}
	got := connectInstanceConfig(&connect.DescribeInstanceOutput{Instance: &in}, attrs)
	want := map[string]any{
		"identity_management_type": "CONNECT_MANAGED", "inbound_calls_enabled": true, "outbound_calls_enabled": false,
		"instance_alias": "support-center", "contact_flow_logs_enabled": true, "contact_lens_enabled": false,
		"early_media_enabled": true, "multi_party_conference_enabled": false, "auto_resolve_best_voices_enabled": true,
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("connectInstanceConfig =\n%#v\nwant\n%#v", got, want)
	}
}

func TestLexBotConfig(t *testing.T) {
	got := lexBotConfig(&lexmodelsv2.DescribeBotOutput{
		BotName: aws.String("support"), RoleArn: aws.String("arn:aws:iam::1:role/lex"), IdleSessionTTLInSeconds: aws.Int32(300),
		Description: aws.String("triage bot"), BotType: lextypes.BotTypeBot,
		DataPrivacy: &lextypes.DataPrivacy{ChildDirected: false},
	})
	want := map[string]any{
		"name": "support", "role_arn": "arn:aws:iam::1:role/lex", "idle_session_ttl_in_seconds": int32(300),
		"description": "triage bot", "type": "Bot", "data_privacy": []any{map[string]any{"child_directed": false}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("lexBotConfig =\n%#v\nwant\n%#v", got, want)
	}
	network := lexBotConfig(&lexmodelsv2.DescribeBotOutput{
		BotName: aws.String("hub"), RoleArn: aws.String("r"), IdleSessionTTLInSeconds: aws.Int32(60), BotType: lextypes.BotTypeBotNetwork,
		BotMembers: []lextypes.BotMember{{BotMemberId: aws.String("B1"), BotMemberName: aws.String("support"),
			BotMemberAliasId: aws.String("A1"), BotMemberAliasName: aws.String("live"), BotMemberVersion: aws.String("3")}},
	})
	if m, _ := network["members"].([]any); len(m) != 1 || !reflect.DeepEqual(m[0], map[string]any{"id": "B1", "name": "support", "alias_id": "A1", "alias_name": "live", "version": "3"}) {
		t.Errorf("members = %#v", network["members"])
	}
}

func TestConnectUserConfig(t *testing.T) {
	u := connecttypes.User{
		Username: aws.String("jdoe"), RoutingProfileId: aws.String("rp-1"), SecurityProfileIds: []string{"sp-2", "sp-1"},
		HierarchyGroupId: aws.String("hg-1"),
		PhoneConfig: &connecttypes.UserPhoneConfig{PhoneType: connecttypes.PhoneTypeSoftPhone, AutoAccept: false,
			AfterContactWorkTimeLimit: 30},
		IdentityInfo: &connecttypes.UserIdentityInfo{FirstName: aws.String("J"), LastName: aws.String("Doe"), Email: aws.String("j@example.com")},
	}
	got := connectUserConfig("inst-1", &u)
	want := map[string]any{
		"instance_id": "inst-1", "name": "jdoe", "routing_profile_id": "rp-1",
		"security_profile_ids": []any{"sp-1", "sp-2"}, "hierarchy_group_id": "hg-1",
		"phone_config":  []any{map[string]any{"phone_type": "SOFT_PHONE", "auto_accept": false, "after_contact_work_time_limit": int32(30)}},
		"identity_info": []any{map[string]any{"first_name": "J", "last_name": "Doe", "email": "j@example.com"}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("connectUserConfig =\n%#v\nwant\n%#v", got, want)
	}
}

// The tagging index keeps listing deleted users for a while; those are skipped, not failures.
func TestDeletedConnectUserIsSkipped(t *testing.T) {
	err := connectUserLookupError(&connecttypes.ResourceNotFoundException{Message: aws.String("User not found: u-1")})
	if !errors.Is(err, ErrSkipped) {
		t.Errorf("not-found user: %v, want a skip", err)
	}
	other := connectUserLookupError(&connecttypes.AccessDeniedException{Message: aws.String("denied")})
	if errors.Is(other, ErrSkipped) {
		t.Errorf("access denied must stay a failure, got a skip")
	}
}
