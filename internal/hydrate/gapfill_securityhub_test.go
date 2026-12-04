package hydrate

import (
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/securityhub"
	shtypes "github.com/aws/aws-sdk-go-v2/service/securityhub/types"
)

func TestSecurityHubAdministrator(t *testing.T) {
	cases := []struct {
		name string
		out  *securityhub.GetAdministratorAccountOutput
		want string
	}{
		{"member of an organization", &securityhub.GetAdministratorAccountOutput{Administrator: &shtypes.Invitation{AccountId: aws.String("222222222222")}}, "222222222222"},
		{"standalone", &securityhub.GetAdministratorAccountOutput{}, ""},
		{"the administrator itself", &securityhub.GetAdministratorAccountOutput{Administrator: &shtypes.Invitation{AccountId: aws.String("111111111111")}}, ""},
		{"call failed", nil, ""},
	}
	for _, c := range cases {
		if got := securityHubAdministrator(c.out, "111111111111"); got != c.want {
			t.Errorf("%s: administrator = %q, want %q", c.name, got, c.want)
		}
	}
}
