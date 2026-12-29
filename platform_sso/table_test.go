package main

import (
	"reflect"
	"strings"
	"testing"
)

const registered = `Time: 2026-12-29 03:51:04 +0000

Device Configuration:
 {
  "_deviceSigningKeyData" : "c2VjcmV0",
  "accountDisplayName" : "Okta Verify",
  "extensionIdentifier" : "com.okta.mobile.auth-service-extension",
  "extensionTeamIdentifier" : "B7F62B65BN",
  "loginFrequency" : 28800,
  "loginType" : "POLoginTypeUserSecureEnclaveKey (2)",
  "registrationCompleted" : true,
  "temporaryAccountCredentials" : {

  }
}

Login Configuration:
 {
  "clientID" : "0oaexample",
  "deviceContext" : "c2VjcmV0",
  "issuer" : "https://login.example.com"
}

User Configuration:
 {
  "_sepKeyData" : "c2VjcmV0",
  "lastLoginDate" : "2026-12-29T02:11:43Z",
  "state" : "POUserStateNormal (0)",
  "userLoginConfiguration" : {
    "loginUserName" : "j***@example.com"
  }
}

SSO Tokens:
Received:
2026-12-29T02:11:43Z
Expiration:
2026-12-29T02:16:43Z (Expired)
`

const unconfigured = `Time: 2025-06-18 20:42:20 +0000

Device Configuration:
 (null)

Login Configuration:
 (null)

User Configuration:
 (null)

`

func TestParseState(t *testing.T) {
	// Configuration profile present, nobody registered yet.
	pending := strings.Replace(unconfigured, "(null)",
		`{ "extensionIdentifier" : "com.example.sso", "registrationCompleted" : false }`, 1)

	for name, tc := range map[string]struct {
		in   string
		want map[string]string
	}{
		"registered": {registered, map[string]string{
			"registration_completed":    "1",
			"extension_identifier":      "com.okta.mobile.auth-service-extension",
			"extension_team_identifier": "B7F62B65BN",
			"account_display_name":      "Okta Verify",
			"login_type":                "POLoginTypeUserSecureEnclaveKey (2)",
			"issuer":                    "https://login.example.com",
			"client_id":                 "0oaexample",
			"user_state":                "POUserStateNormal (0)",
			"login_user_name":           "j***@example.com",
			"last_login_date":           "2026-12-29T02:11:43Z",
			"tokens_received":           "2026-12-29T02:11:43Z",
			"tokens_expiration":         "2026-12-29T02:16:43Z",
			"device_config":             `{"accountDisplayName":"Okta Verify","extensionIdentifier":"com.okta.mobile.auth-service-extension","extensionTeamIdentifier":"B7F62B65BN","loginFrequency":28800,"loginType":"POLoginTypeUserSecureEnclaveKey (2)","registrationCompleted":true}`,
			"login_config":              `{"clientID":"0oaexample","issuer":"https://login.example.com"}`,
			"user_config":               `{"lastLoginDate":"2026-12-29T02:11:43Z","state":"POUserStateNormal (0)","userLoginConfiguration":{"loginUserName":"j***@example.com"}}`,
		}},
		"pending": {pending, map[string]string{
			"registration_completed": "0",
			"extension_identifier":   "com.example.sso",
			"device_config":          `{"extensionIdentifier":"com.example.sso","registrationCompleted":false}`,
		}},
		"unconfigured": {unconfigured, map[string]string{"registration_completed": "0"}},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := parseState([]byte(tc.in))
			if err != nil {
				t.Fatal(err)
			}
			cols := map[string]bool{}
			for _, c := range columns() {
				cols[c.Name] = true
				if got[c.Name] != tc.want[c.Name] {
					t.Errorf("%s = %q, want %q", c.Name, got[c.Name], tc.want[c.Name])
				}
			}
			for k := range got {
				if !cols[k] {
					t.Errorf("row has undeclared column %q", k)
				}
			}
		})
	}
}

func TestParseStateRejectsUnknownFormat(t *testing.T) {
	for _, in := range []string{"", "app-sso: something else\n", strings.Replace(registered, `"clientID" :`, `"clientID"`, 1)} {
		if row, err := parseState([]byte(in)); err == nil {
			t.Errorf("parseState(%.30q) = %v, want error", in, row)
		}
	}
}

func TestSectionDropsSecrets(t *testing.T) {
	got, err := section([]byte(`
Login Configuration:
 {
  "deviceContext" : "x",
  "temporaryAccountCredentials" : { "user" : "x" },
  "customLoginRequestValues" : { "password" : "x" },
  "customKeyRequestHeaderClaims" : [ { "name" : "token", "value" : "x" } ],
  "nested" : { "client_id" : "keep", "client_secret" : "x" },
  "tokenEndpointURL" : "keep",
  "list" : [ { "_keyData" : "x", "loginPreSharedKey" : "x", "realm" : "keep" } ],
  "invalidCredentialPredicate" : "keep"
}
`), "Login Configuration")
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]any{
		"nested":                     map[string]any{"client_id": "keep"},
		"tokenEndpointURL":           "keep",
		"list":                       []any{map[string]any{"realm": "keep"}},
		"invalidCredentialPredicate": "keep",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

func TestAppSSOArgs(t *testing.T) {
	for _, tc := range []struct{ euid, want string }{
		{"501", "/usr/bin/app-sso platform -s"},
		{"0", "/bin/launchctl asuser 501 /usr/bin/sudo -n -H -u #501 /usr/bin/app-sso platform -s"},
		{"502", ""}, // another user: must not report their state as 501's
	} {
		args, err := appSSOArgs(tc.euid, "501")
		if got := strings.Join(args, " "); got != tc.want || (err != nil) != (tc.want == "") {
			t.Errorf("euid %s: got %q, %v; want %q", tc.euid, got, err, tc.want)
		}
	}
}
