# Campus osquery extensions

osquery extensions for Mac inventory and management at Campus.

## Extensions

### `mac_enclosure_color`

Exposes a `mac_enclosure_color` table returning the running Mac's enclosure color (e.g. "Space Black", "Midnight", "Sky Blue").

```sql
SELECT * FROM mac_enclosure_color;
-- color        | color_code | model        | product_type
-- Space Black  | 9          | MacBook Pro  | Mac16,5
```

Data sources:

- `MobileGestalt` (`/usr/lib/libMobileGestalt.dylib`) — `ProductType`, `DeviceEnclosureColor`.
- `system_profiler SPHardwareDataType -json` — Model Name (MobileGestalt's marketing-name keys return "macOS" on recent macOS, so we shell out for this).

The numeric `DeviceEnclosureColor` is mapped to a color name using the convention popularized by [munkireport's iBridge module](https://github.com/munkireport/ibridge) — the same numeric code maps to different colors on different Mac product lines, so model name disambiguation is required.

### `dot1x`

Exposes a `dot1x` table with per-interface 802.1X / EAPOL supplicant state:
EAP method (outer + inner), supplicant state, client status / failure codes,
authenticator MAC, and mode.

```sql
SELECT interface, state_name, supplicant_state_name, eap_type_name FROM dot1x;
-- en0 | Running | Authenticated | EAP-TLS
```

The table implementation lives upstream in
[macadmins/osquery-extension PR #113](https://github.com/macadmins/osquery-extension/pull/113)
(`tables/dot1x`); `go.mod` pins it to that PR's branch via a `replace`. This
wrapper registers **only** `dot1x`, because fleetd already bundles the other
macadmins tables and loading the full macadmins extension would collide with
them. Delete this extension once a fleetd release ships `dot1x` itself.

### `platform_sso`

Exposes a `platform_sso` table with the console user's Platform SSO state, parsed
from `app-sso platform -s`. One row per Mac; no rows when nobody is logged in.

```sql
SELECT username, registration_completed, account_display_name, user_state FROM platform_sso;
-- jdoe | 1 | Okta Verify | POUserStateNormal (0)

-- Fleet policy: device and user are both registered with Okta
SELECT 1 FROM platform_sso
WHERE extension_identifier = 'com.okta.mobile.auth-service-extension'
  AND registration_completed = 1 AND user_state LIKE 'POUserStateNormal%';

-- Anything without its own column is in device_config, login_config or user_config
SELECT json_extract(device_config, '$.fileVaultPolicy') FROM platform_sso;
```

- `registration_completed = 0` with a NULL `extension_identifier` means Platform
  SSO isn't configured; with an identifier, it is configured but not registered.
- macOS masks `login_user_name` (`j***@example.com`).
- Key material (`_`-prefixed keys), `deviceContext`, IdP-defined `custom*` values
  and claims, and credential, secret and pre-shared-key fields are dropped from
  the JSON at any depth.

fleetd's built-in `app_sso_platform` table requires a Kerberos realm and returns
nothing for Okta. Consider dropping this extension once
[fleetdm/fleet#52487](https://github.com/fleetdm/fleet/issues/52487) ships.

### `touchid` — moved upstream

The `touchid_system_config` and `touchid_user_config` tables now live in
[macadmins/osquery-extension](https://github.com/macadmins/osquery-extension)
as of [v1.5.1](https://github.com/macadmins/osquery-extension/releases/tag/v1.5.1)
(see [PR #110](https://github.com/macadmins/osquery-extension/pull/110) and
[PR #111](https://github.com/macadmins/osquery-extension/pull/111)). Use the
upstream extension instead of this repo for Touch ID data.

### Build

```sh
cd mac_enclosure_color
GOOS=darwin go build -o "$(basename "$PWD").ext"
```

Or build everything with `make build` from the repo root.

### Test

```sh
osqueryi --extension ./mac_enclosure_color.ext
osquery> SELECT * FROM mac_enclosure_color;
```

Run the unit tests for all extensions with `make test`.

### Deploy with Fleet

Drop the `.ext` binary into your Fleet `fleetd` agent's extensions directory; orbit auto-loads extensions on startup. Sign and notarize the binary with your Developer ID for clean Gatekeeper handling.

## License

MIT
