package hydrate

import (
	"reflect"
	"testing"
)

func TestCognitoKeepsTheVerificationTemplateOverItsLegacyMirrors(t *testing.T) {
	cfg := map[string]any{
		"name":                       "pool",
		"email_verification_message": "code {####}",
		"email_verification_subject": "Verify",
		"sms_verification_message":   "sms {####}",
		"verification_message_template": []any{map[string]any{
			"default_email_option": "CONFIRM_WITH_CODE",
			"email_message":        "code {####}",
			"email_subject":        "Verify",
		}},
	}

	dropCognitoLegacyVerificationMessages(cfg)

	want := map[string]any{
		"name":                     "pool",
		"sms_verification_message": "sms {####}",
		"verification_message_template": []any{map[string]any{
			"default_email_option": "CONFIRM_WITH_CODE",
			"email_message":        "code {####}",
			"email_subject":        "Verify",
		}},
	}
	if !reflect.DeepEqual(cfg, want) {
		t.Errorf("got %#v\nwant %#v", cfg, want)
	}
}

func TestCognitoWithoutATemplateKeepsItsLegacyMessages(t *testing.T) {
	cfg := map[string]any{"email_verification_message": "code {####}"}

	dropCognitoLegacyVerificationMessages(cfg)

	if cfg["email_verification_message"] != "code {####}" {
		t.Errorf("dropped a message with nothing to replace it: %#v", cfg)
	}
}
