package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"regexp"
	"strconv"
	"syscall"
	"time"

	"github.com/osquery/osquery-go/plugin/table"
)

// cmdTimeout bounds app-sso so a hung SSO agent can't block osqueryd.
const cmdTimeout = 10 * time.Second

func columns() []table.ColumnDefinition {
	return []table.ColumnDefinition{
		table.BigIntColumn("uid"), // console user the state was read for
		table.TextColumn("username"),
		table.IntegerColumn("registration_completed"), // device registration; 0 when Platform SSO isn't configured
		table.TextColumn("extension_identifier"),      // NULL when Platform SSO isn't configured
		table.TextColumn("extension_team_identifier"),
		table.TextColumn("account_display_name"),
		table.TextColumn("login_type"), // e.g. "POLoginTypeUserSecureEnclaveKey (2)"
		table.TextColumn("issuer"),
		table.TextColumn("client_id"),
		table.TextColumn("user_state"),      // e.g. "POUserStateNormal (0)"; NULL when the user isn't registered
		table.TextColumn("login_user_name"), // masked by macOS, e.g. "r***@example.com"
		table.TextColumn("last_login_date"),
		table.TextColumn("tokens_received"),
		table.TextColumn("tokens_expiration"),
		table.TextColumn("device_config"), // full sections as JSON, for json_extract()
		table.TextColumn("login_config"),
		table.TextColumn("user_config"),
	}
}

// generate returns one row for the console user, or none at the login window.
//
// ponytail: console user only; other fast-user-switched sessions are ignored.
// Loop over logged-in uids here if shared Macs ever matter.
func generate(ctx context.Context, _ table.QueryContext) ([]map[string]string, error) {
	fi, err := os.Stat("/dev/console")
	if err != nil {
		return nil, err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return nil, errors.New("no stat data for /dev/console")
	}
	if st.Uid < 500 { // root at the login window, _mbsetupuser in Setup Assistant
		return nil, nil
	}
	uid := strconv.FormatUint(uint64(st.Uid), 10)

	out, err := appSSOState(ctx, uid)
	if err != nil {
		return nil, fmt.Errorf("app-sso platform -s: %w", err)
	}
	row, err := parseState(out)
	if err != nil {
		return nil, err
	}
	row["uid"] = uid
	if u, err := user.LookupId(uid); err == nil {
		row["username"] = u.Username
	}
	return []map[string]string{row}, nil
}

// appSSOState runs app-sso as uid inside their login session: the state is per
// user, and osqueryd runs as root outside any session.
func appSSOState(ctx context.Context, uid string) ([]byte, error) {
	args, err := appSSOArgs(strconv.Itoa(os.Geteuid()), uid)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, cmdTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, args[0], args[1:]...)
	cmd.WaitDelay = time.Second // don't wait on grandchildren holding stdout
	return cmd.Output()
}

// appSSOArgs returns the command for euid to read uid's state. Only root can
// read another user's; anyone else would get their own state labelled as uid's.
func appSSOArgs(euid, uid string) ([]string, error) {
	args := []string{"/usr/bin/app-sso", "platform", "-s"}
	switch euid {
	case uid:
		return args, nil
	case "0":
		return append([]string{"/bin/launchctl", "asuser", uid, "/usr/bin/sudo", "-n", "-H", "-u", "#" + uid}, args...), nil
	}
	return nil, fmt.Errorf("uid %s can't read the state of console user %s; run as root", euid, uid)
}

var tokensRe = regexp.MustCompile(`(?m)^SSO Tokens:\nReceived:\n(\S+)\nExpiration:\n(\S+)`)

// parseState turns `app-sso platform -s` output into a row. Values that are
// absent are left out of the row (NULL).
func parseState(out []byte) (map[string]string, error) {
	device, err := section(out, "Device Configuration")
	if err != nil {
		return nil, err
	}
	login, err := section(out, "Login Configuration")
	if err != nil {
		return nil, err
	}
	usr, err := section(out, "User Configuration")
	if err != nil {
		return nil, err
	}

	row := map[string]string{"registration_completed": "0"}
	if done, _ := device["registrationCompleted"].(bool); done {
		row["registration_completed"] = "1"
	}
	set := func(col string, v any) {
		if s, _ := v.(string); s != "" {
			row[col] = s
		}
	}
	set("extension_identifier", device["extensionIdentifier"])
	set("extension_team_identifier", device["extensionTeamIdentifier"])
	set("account_display_name", device["accountDisplayName"])
	set("account_display_name", login["accountDisplayName"]) // where older macOS puts it
	set("login_type", device["loginType"])
	set("issuer", login["issuer"])
	set("client_id", login["clientID"])
	set("user_state", usr["state"])
	set("last_login_date", usr["lastLoginDate"])
	if ulc, ok := usr["userLoginConfiguration"].(map[string]any); ok {
		set("login_user_name", ulc["loginUserName"])
	}
	if m := tokensRe.FindSubmatch(out); m != nil {
		row["tokens_received"], row["tokens_expiration"] = string(m[1]), string(m[2])
	}

	for col, cfg := range map[string]map[string]any{
		"device_config": device, "login_config": login, "user_config": usr,
	} {
		if cfg == nil {
			continue
		}
		b, err := json.Marshal(cfg)
		if err != nil {
			return nil, err
		}
		row[col] = string(b)
	}
	return row, nil
}

// section decodes the JSON object under "<name>:". It returns nil for "(null)"
// and an error if the heading is missing, i.e. Apple changed the format.
// Sensitive keys are dropped so they don't end up in Fleet or query logs.
func section(out []byte, name string) (map[string]any, error) {
	_, rest, ok := bytes.Cut(out, []byte("\n"+name+":\n"))
	if !ok {
		return nil, fmt.Errorf("unexpected app-sso output: no %q section", name)
	}
	rest = bytes.TrimSpace(rest)
	if bytes.HasPrefix(rest, []byte("(null)")) {
		return nil, nil
	}
	dec := json.NewDecoder(bytes.NewReader(rest)) // stops at the end of the object
	dec.UseNumber()
	var cfg map[string]any
	if err := dec.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("parsing %q: %w", name, err)
	}
	redact(cfg)
	return cfg, nil
}

// sensitiveKey matches keys whose values may hold secrets or key material,
// including the free-form custom*Values/custom*Claims maps an IdP can put
// anything in.
//
// ponytail: denylist, so new non-secret Apple keys show up without a release;
// extend it if a future macOS adds a secret under a name it misses.
var sensitiveKey = regexp.MustCompile(`(?i)^_|^custom.*(values|claims)$|^deviceContext$|credentials$|secret|preSharedKey|psk$`)

// redact deletes sensitive keys from v at any depth.
func redact(v any) {
	switch v := v.(type) {
	case map[string]any:
		for k, child := range v {
			if sensitiveKey.MatchString(k) {
				delete(v, k)
			} else {
				redact(child)
			}
		}
	case []any:
		for _, child := range v {
			redact(child)
		}
	}
}
