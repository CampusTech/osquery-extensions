// Command platform_sso is an osquery extension that exposes a platform_sso
// table: the console user's Platform SSO state, parsed from
// `app-sso platform -s`.
//
// Fleet's own app_sso_platform table only returns rows for IdPs that report a
// Kerberos realm (Entra), so it is always empty for Okta. The different table
// name lets this load alongside fleetd.
//
// Build:
//
//	GOOS=darwin go build -ldflags "-X main.version=0.1.0" -o platform_sso.ext
package main

import (
	"github.com/CampusTech/osquery-extensions/extserver"
	"github.com/osquery/osquery-go/plugin/table"
)

// version is reported in osquery_extensions.version. Release builds set it
// with -ldflags "-X main.version=<tag without v>".
var version = "dev"

func main() {
	extserver.Main("platform_sso", version,
		table.NewPlugin("platform_sso", columns(), generate))
}
