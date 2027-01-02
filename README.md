# open-unifi

A minimal, self-contained UniFi control plane for UniFi devices — currently
targeting the UAP-AC-Pro-Gen2 (`U7PG2`, live-proven) plus the Tier-1 qca956x
siblings at the parameter level (`U7LT`, `U7MP`, `U7MSH`, `U7LR` —
fixture-pinned, no bench hardware yet): inform/adoption protocol server,
admin REST API + web console, and Prometheus metrics. The Terraform provider
lives in [terraform-provider-open-unifi](https://github.com/lucavb/terraform-provider-open-unifi).
Wire behavior was reverse-engineered byte-for-byte from the official
controller's bytecode — see `docs/`.

Not a firmware replacement: the device keeps its stock firmware and is managed
over the standard inform channel.

## Layout

- `cmd/openunifi/` — controller binary (inform server, UDP discovery, admin API, metrics).
- `integration/provider/` — contract tests against [terraform-provider-open-unifi](https://github.com/lucavb/terraform-provider-open-unifi).
- `internal/inform/` — inform packet codec: 40-byte header, AES-128-CBC, AES-GCM (header-bound AAD), zlib.
- `internal/server/` — inform handler, adoption state machine, `mgmt_cfg`/`system_cfg` builders, UDP :10001 discovery listener.
- `internal/store/` — device persistence (JSON-file backed, atomic writes).
- `internal/adminapi/` — REST under `/api/v1/*`, bearer-token auth, embedded web console at `/`.
- `internal/app/` — glue: Backend adapter over the store, wireless config persistence, metrics poller.
- `internal/metrics/` — Prometheus collectors (`openunifi_*`).
- `web/` — the admin console: a minimal Vite project (Vue 3, no runtime compiler) with a network map as its home page and Playwright tests in `web/e2e/`; its build output `internal/adminapi/static/dist` is never committed — the CI web job and the Docker image's node stage build it, and it is go:embed'ed into the single-binary deploy.
- `docs/` — protocol specifications (bytecode-cited).

## Build & run

Agent / CI matrix (including golangci-lint): [`AGENTS.md`](AGENTS.md).

```
make check          # CI check job: tracked gofmt + vet + test (not golangci-lint)
make build          # go build ./...
make test           # go test ./...
make hooks          # one-time: install pinned lefthook + golangci-lint, wire git hooks
make lint           # golangci-lint, pinned to CI's version
```

Git hooks: `make hooks` is one-time setup per clone. pre-commit formats and lints only the staged Go files (fast, auto-fixes and re-stages); pre-push runs the Go jobs of CI (`make check`, `make build`, `make lint`) in parallel; it does not run the `web/` unit or Playwright tests. The first run on a new machine is slower while caches warm — `make hooks-prime` warms them ahead of time. Both hooks honor the standard lefthook bypass: `LEFTHOOK=0` skips them.

```
go run ./cmd/openunifi \
  --listen-inform :8080 \
  --listen-admin 127.0.0.1:8443 \
  --listen-discovery :10001 \
  --discovery \
  --data-dir data \
  --controller-url http://<this-host>:8080 \
  --admin-token <secret>
```

All flags: `--listen-inform` (device inform endpoint), `--listen-admin`
(admin API/console/metrics), `--listen-discovery` + `--discovery` (UDP 10001
announce listener), `--data-dir` (devices.json), `--controller-url`
(the URL devices should inform to; embedded in the pushed config),
`--admin-token`
(bearer auth for `/api/v1/*` AND `/metrics`; empty disables auth entirely and logs
a loud startup warning — env fallback `OPEN_UNIFI_ADMIN_TOKEN`),
`--allow-plaintext-inform` (reject by default, like the real controller),
`--client-history` + `--client-history-retention` (opt-in client event history,
see [Client events and AP history](#client-events-and-ap-history); env
`OPEN_UNIFI_CLIENT_HISTORY` / `OPEN_UNIFI_CLIENT_HISTORY_RETENTION`),
`--log-level`, `--log-format` (logging is human-readable TEXT by default;
`--log-format json` / env `OPEN_UNIFI_LOG_FORMAT=json` opts into one-JSON-object-per-line
output — this flips the prior always-JSON behavior),
`--otlp-endpoint` (opt-in OTLP/HTTP tracing, e.g. `http://127.0.0.1:4318`; empty = tracing
off unless `OTEL_EXPORTER_OTLP_ENDPOINT(_TRACES)` is set; `http://` = plaintext transport,
`https://` = TLS; `OTEL_SDK_DISABLED=true` force-disables; standard
`OTEL_EXPORTER_OTLP_HEADERS/TIMEOUT/COMPRESSION`, `OTEL_SERVICE_NAME`,
`OTEL_RESOURCE_ATTRIBUTES` are honored natively by the SDK). When tracing is on, JSON
log lines carry `trace_id`/`span_id` (see `docs/alloy-openunifi.example.alloy` for a
Grafana Alloy example wiring OTLP into Tempo and the controller log into Loki).

Inform traces include child spans (`inform.handle`, `inform.decode`, `inform.adoption.decide`,
`inform.render_system_cfg`) with attributes such as `openunifi.device.mac` and
`openunifi.adoption.outcome`. Example Tempo TraceQL (RFC3339 time bounds in the UI):

```
{ resource.service.name = "openunifi" && name = "POST /inform" }
{ resource.service.name = "openunifi" && openunifi.adoption.outcome = "setparam" }
```

Link Loki JSON logs to Tempo with a derived field on `trace_id` (documented in the Alloy example).

Per-device admin intent (regulatory country code, SSH public keys, SSH
password) is managed only through the admin API, web console, or Terraform
`open-unifi_device` — there are no controller startup flags for those fields.

## Container

```
docker build -t open-unifi:local .
```

Images are published to GHCR on every push to `main` (tagged by commit SHA):

```
docker run -d \
  -e OPEN_UNIFI_ADMIN_TOKEN=<secret> \
  -v openunifi-data:/data \
  -p 8080:8080 -p 10001:10001/udp \
  ghcr.io/lucavb/open-unifi:sha-<commit> \
  --controller-url http://<this-host>:8080
```

The JSON store lives in `/data` — baked into the entrypoint, so mount a
volume there. Flags after the image name are passed to `openunifi` and may
repeat any flag (last one wins). The admin API/console/metrics bind
`127.0.0.1:8443` *inside* the container: reach them via `--network host`
(drop the `-p` flags), or publish with
`--listen-admin 0.0.0.0:8443 --allow-insecure-admin` — a lab-only
plaintext bind; restrict access to it. Bind mounts need
`chown 65532:65532` on the host (the image runs as distroless nonroot);
named volumes work as-is.

## Onboarding a factory device

1. Start the controller on a host the device can reach.
2. On the device (SSH, factory creds): `set-inform http://<controller-host>:8080/inform`.
3. The device's first inform appears in the console's *Adopt* page (or
   `POST /api/v1/pending/<mac>/adopt`).
4. The controller pushes `mgmt_cfg` with a fresh per-device `x_authkey`;
   the device re-keys automatically and reports back. Full provisioning
   (`cfgversion` + `system_cfg` + `blocked_sta` + `mgmt_cfg`) follows,
   carrying the WLAN/VLAN configuration.
5. Heartbeats settle into `noop` responses with a 15 s interval; state,
   uptime, client counts, and traffic appear on `:8443/metrics`. An adopted
   device silent for more than ~3 minutes is marked `lost` (state 4) and
   recovers on its next inform.

## Admin API (JSON, bearer when `--admin-token` set)

```
GET/POST      /api/v1/devices          list / register (adopt whitelist)
GET/PATCH/DELETE /api/v1/devices/{mac}
GET/POST      /api/v1/devices/{mac}/blocked     list / block a client
                                          (POST body {"mac":"<client>"}; idempotent)
DELETE        /api/v1/devices/{mac}/blocked/{client}   unblock (404 when not blocked)
POST          /api/v1/devices/{mac}/reboot          arm remote reboot
                                          (fires on the device's next inform)
POST          /api/v1/devices/{mac}/factory-reset   arm remote factory reset
                                          (fires on the device's next inform)
GET           /api/v1/pending           unadopted devices heard so far
POST          /api/v1/pending/{mac}/adopt
GET/PUT       /api/v1/devices/{mac}/wireless   per-device WLAN envelope ({"wlans":[…]})
POST/GET/PUT/DELETE /api/v1/devices/{mac}/wireless/{name}   one WLAN on that device
GET           /api/v1/devices/{mac}/radios          per-radio echo + admin intent
PUT/DELETE    /api/v1/devices/{mac}/radios/{radio} set / clear per-radio intent
GET           /api/v1/clients           every client, with its current (or last) AP
GET           /api/v1/events            client event log (needs --client-history)
GET           /api/v1/clients/{mac}/history   client's AP assignment history (needs --client-history)
GET           /api/v1/whoami
GET           /metrics                  Prometheus (requires the token when one is set)
GET           /healthz
```

Device PATCH fields (strict body, unknown fields rejected): `name`
(1–64 chars, no control characters; `""` clears), `site_id`
(1–64 chars, `A–Z a–z 0–9 . _ -`, leading alphanumeric), and
`led_override` (`"on"` | `"off"` | `"default"`, where `"default"` clears
the override back to the site default). Omitted fields are left unchanged.
`ssh_password` is optional: omitted leaves it unchanged, explicit `""` stops
managing it (does not reset the device password), and nonempty sets it.
`regulatory_country_code` is optional: omitted leaves it unchanged, `0`
clears the override (render default 840), and `1..999` sets ISO 3166-1 numeric
country. `ssh_public_keys` is optional: omitted leaves the list unchanged;
present (including `[]`) wholesale-replaces the managed authorized_keys lines.
After password management is cleared, future full provisioning reuses the
last controller-pushed password cache when available, rather than erasing
device credentials. The response is the updated device view.

Blocking a client takes effect on the device's next inform: the controller
delivers the blocked list inside the same `setparam` that carries
`system_cfg` (the `blocked_sta` field), exactly like a WLAN change — a
fresh `cfgversion` is minted and the device confirms it by echoing the new
version back.

Wireless fields per WLAN: `name`, `ssid`, `security` (`open` | `wpa-p` |
`wpa3-p` | `wpa2-wpa3` | `wpa-eap`), `passphrase` (≥8, required for the
PSK family `wpa-p`/`wpa3-p`/`wpa2-wpa3`, rejected for `open`, optional
for `wpa-eap`), `vlan` (1–4094),
`enabled`. `wpa-eap` requires an inline RADIUS profile:
`radius_servers` (1–4 `{ip, port}` auth servers, port default 1812),
`radius_secret` (shared secret, emitted verbatim), and
`radius_vlan_mode` (`disabled`/`optional`/`required` → system_cfg
`dynamic_vlan` 0/1/2). Radius fields on non-EAP WLANs are rejected.
Control characters are rejected in all
fields (they would inject `system_cfg` rows). Disabling a WLAN removes it
from the pushed config entirely.

Per-radio intent: `PUT /api/v1/devices/{mac}/radios/{radio}` with
`{"channel": 36}` and/or `{"txpower": 8 | "auto"}` (wholesale replace —
absent fields clear). Intent survives inform echoes, rides full
provisioning after a one-per-change cfgversion bump, and overlays the
device's radio_table echo in the rendered `radio.<n>.channel`/`txpower`
rows. Validation: channel `ng` 0–14 / `na` 0 or 36–165; fixed txpower
must fit the device-reported bounds; unknown bands are rejected.

## Client events and AP history

The controller derives the same client events as the official System Log
(*Client Devices*: WiFi Client Connected / Disconnected / Roamed) from the
station tables the APs report. A roam shows up as a disconnect on one AP and
a connect on another, in either order; the controller correlates the two
(a disconnect is held for 30 s waiting for the client to appear elsewhere).
Each event carries the client, AP(s), SSID, channel, and — on disconnect —
the connection time and data used.

- **Current assignment** needs no setup: the console's *Clients* page and
  `GET /api/v1/clients` show which AP every client is on now (or was last seen
  on).
- **Log lines** are always written (`client event` at info level).
- **Persisted history is opt-in**, because a per-client location history is
  personal data. Enable it with `--client-history` or
  `OPEN_UNIFI_CLIENT_HISTORY=true`; events are appended to
  `<data-dir>/client-events.jsonl` (mode 0600) and kept for
  `--client-history-retention` / `OPEN_UNIFI_CLIENT_HISTORY_RETENTION`
  (default `30d`; `d` = days, also accepts `12h`, `90m`) up to a hard cap of
  200,000 events. A flag overrides its environment variable; an invalid value
  stops startup. Turning the flag off stops recording but does not delete the
  file.

With history on, the console's *Events* page and
`GET /api/v1/events?client=&ap=&key=&since=&until=&limit=` list the events
(newest first), and `GET /api/v1/clients/{mac}/history` returns the AP
assignment intervals `{ap, ap_name, ssid, channel, from, to}` (times in unix
milliseconds; `to` is omitted while ongoing). With history off, both answer
`{"enabled": false, ...}` with an empty list.

## Terraform

```hcl
terraform {
  required_providers {
    open-unifi = { source = "registry.terraform.io/lucavb/open-unifi" }
  }
}

provider "open-unifi" {
  url   = "http://10.0.0.5:8443"
  token = var.admin_token
}

resource "open-unifi_device" "ap" {
  mac  = "f0:9f:c2:84:8f:2a"
  name = "office-ap"
  ssh_password            = var.device_ssh_password # optional, sensitive
  regulatory_country_code = 840
  ssh_public_keys         = ["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI… admin@workstation"]
}

# Per-device WLANs: PUT /api/v1/devices/{mac}/wireless ({"wlans":[…]}) or the
# item routes under /api/v1/devices/{mac}/wireless/{name}. The removed
# `open-unifi_wlan` resource had site-wide scope; WLAN intent is per AP now.
```

`open-unifi_device` manages a device by MAC, including optional per-device
`ssh_password` (Sensitive), `regulatory_country_code`, and ordered
`ssh_public_keys`. Changes mint `cfgversion` for that device only.

**Breaking migration:** `open-unifi_access_point` was renamed to
`open-unifi_device` with no state migration or alias. `open-unifi_site_settings`
and `/api/v1/site-settings` are removed — set country and SSH keys on each
device instead. Update configuration and remove/import or recreate state as
appropriate.

See the provider repo [`examples/terraform/`](https://github.com/lucavb/terraform-provider-open-unifi/tree/main/examples/terraform) for local dev overrides and sample configuration.

## WLAN provisioning status

Managed WLANs and per-device SSH public keys are pushed to adopted
devices on the normal inform loop (`system_cfg` full provisioning). End-user
WLAN acceptance evidence for U7PG2 firmware 6.8.2.15592 remains tracked in
`docs/WLAN-ACCEPTANCE-6.8.2.15592.md` (template, not a release claim).
The Tier-1 siblings (U7LT/U7MP/U7MSH/U7LR) are supported at the parameter
level with live acceptance NOT RUN (no bench hardware):
`docs/WLAN-ACCEPTANCE-TIER1-6.8.2.15592.md`, matrix in
`docs/PROTOCOL-systemcfg-system.md` §7.
Per-device SSH-password changes are bench/live-round owed, not live-proven.

## Protocol documentation

- `docs/PROTOCOL.md` — inform wire format, crypto, JSON shapes, adoption FSM.
- `docs/PROTOCOL-mgmt.md` — response envelope, `mgmt_cfg`/`system_cfg`/`blocked_sta` builders, full response catalog.
- `docs/PROTOCOL-discovery.md` — UDP/10001 packet + TLV tables.
- `docs/PROTOCOL-systemcfg-wireless.md` — `radio.*`/`aaa.*`/`wireless.*` schema, VLAN/bridge wiring, `users.1` password format.
- `docs/PROTOCOL-systemcfg-system.md` — the model-/system-class section inventory of the 2026-12-30 official-push closure (mark/qos/macacl/resolv/iptables family/switch/acsdfs), cap-bit gates, deltas reconciliation, residuals, and the Tier-1 model support matrix (§7).
- `docs/WLAN-ACCEPTANCE-TIER1-6.8.2.15592.md` — NOT-RUN live acceptance templates for the Tier-1 qca956x siblings (U7LT/U7MP/U7MSH/U7LR).
- `docs/evidence/` — vendored external reference captures, byte-exact with provenance (blob SHAs, source commit, license) in each directory's README.

Note on provenance: the protocol docs occasionally cite `decomp/…` source names
from the untracked local decompilation workspace (source jar
`tmpwork/data/usr/lib/unifi/lib/ace.jar`, canonical `javap` dumps
`tmpwork/javap/**`); neither the decomp/ outputs nor the decompiled jar are
committed — they are derivative works of Ubiquiti's controller and deliberately
stay out of the tree.

## Threat model

Operational security: the admin listener defaults to `127.0.0.1:8443` and
requires a nonempty bearer token. For remote administration, place it behind
an HTTPS reverse proxy; native admin TLS is intentionally not provided, and
non-loopback plaintext requires the explicit lab-only `--allow-insecure-admin`.
`--allow-anonymous-admin` is likewise an
explicit lab-only exception. Use the proxy's HTTPS URL for controller and
Terraform provider access.

The inform protocol has no device certificates: pre-adoption identity is the
public factory key (`MD5("ubnt")`) plus a MAC claim, and by protocol design
any holder of a device's current or previous key can read that device's
re-key pushes (rotation responses are sealed with the key the device just
used). open-unifi keeps the classic semantics and adds: unencrypted informs
are rejected unless `--allow-plaintext-inform` (and the plaintext path never
rotates keys or initiates adoption), a two-key rotation window (stale keys
stop decrypting after one re-key hop), device inform bodies can never inject
`system_cfg` rows, and per-MAC read-modify-write serialization in the store.
**Run the inform port on a trusted L2 segment.** The admin listener remains
plain HTTP with bearer auth only; do not expose it directly to an untrusted
network. For remote administration, terminate HTTPS in a reverse proxy as
described above.

`data/devices.json` holds live per-device keys (chmod 0600, gitignored);
`devices.json` and per-device `device_wlans` rows hold WLAN passphrases. Treat both as credentials.
The data directory has an exclusive advisory lock to prevent concurrent JSON
writes. Keep it private, encrypt backups, and restore the complete directory
only while stopped. Terraform state can contain tokens and WLAN passphrases;
store it in an encrypted, access-controlled backend with versioned backup and
restore.

## Status & limitations

Byte-exactness, scoped: parts of open-unifi are **verified byte-exact against
the official Linux controller's bytecode** — the crypto layer (AES-128-CBC
including the lenient-padding fallback, AES-GCM with header-bound AAD,
sha512crypt-vs-commons-codec password format), the response envelope, and the
discovery framing. A jar-anchored differential test harness does not exist yet
(see Limitations), so "byte-exact" claims are scoped this way rather than
end-to-end verified.

Known deviations from the classic controller, **fixed in the current fix
wave** (documents updated accordingly): the `radio.<n>.ieee_mode` resolver
(`docs/PROTOCOL-systemcfg-wireless.md` §3.1), `wpa` default 3 (jar AUTO=3), the
per-vap `radio.<n>`/`radio.<n>.virtual.<d>` companion rows, `dhcpc.<n>`
status+devname rows, the `noop.interval` JSON-number type (open-unifi sends a
fixed 15), `inform_url` gating, invented `# sshd`/`# misc` config headers, and
the device-lost window.

Still open (classic behavior vs open-unifi):
- snappy inform payloads (flag `0x04`): the **classic controller decompresses
  them** (`org.xerial.snappy`, `docs/PROTOCOL.md` §1); open-unifi rejects them.
  Live note (2026-09-16): 6.8.2 never sets the bit — flags stayed `0x0003`
  (zlib, CBC) pre-adoption and `0x000b` (zlib + AES-GCM) after, so the
  rejection path never fired.
- discovery replies (cmd-8 announce replies and the "invoke sshd" cmd-10 push):
  classic replies when discoverable (`docs/PROTOCOL.md` §4); open-unifi is
  announce-only. Live note (2026-09-16): replies are not required for adoption
  — the U7PG2 adopted via set-inform with zero server-side UDP/10001 traffic.
- WPA-EAP/RADIUS (2026-09-19): supported via the admin API + web console
  with an inline RADIUS profile per WLAN (auth servers, shared secret,
  dynamic-VLAN mode); accounting (radius.acct), DAS/DAD, interim-update,
  keyid and filter_id rows are omitted (docs/PROTOCOL-systemcfg-wireless.md
  §12). The Terraform provider still pins security to open|wpa-p — radius
  fields and the WPA3 securities there are a follow-up. Live EAP association
  against a bench RADIUS server is not yet proven (see acceptance docs).
- WPA3-Personal/SAE (2026-09-24): `wpa3-p` (SAE-only) and `wpa2-wpa3`
  (WPA2/WPA3 transition) supported via the admin API + web console; the
  renderer emits the jar-decompiled SAE byte contract
  (docs/PROTOCOL-systemcfg-wireless.md §4.3: pmf required/optional, the
  B/F-forced `wpa=2`, the `wpa3.*` + `sae.psk.1.*` rows, `mgmt=SAE`, the
  transition `wpa.psk` duplicate; pinned by
  `internal/server/systemcfg/fixture_wpa3_only_aaa.txt` and
  `fixture_wpa2_wpa3_aaa.txt`). open-unifi does not replicate the classic
  controller's chipset-capability downgrade/drop of WPA3 vaps (documented
  deviation — the admin owns device selection; the bench U7PG2 is
  WPA3-capable). Live WPA3 client association on the bench is not yet
  proven (acceptance rows B4/B5, NOT RUN).
- No firmware upgrade / `upgrade` responses; no hotspot2/OSEN emission;
  no WPA3-Enterprise-192 emission.
- `system.analytics.status` is not emitted (see Limitations).
- Real-device **protocol/control-plane evidence** was captured on 2026-09-16
  (UAP-AC-Pro-Gen2 / U7PG2, firmware 6.8.2.15592): adoption, default-key
  push + key rotation, provisioning, WLAN config push, and steady-state noops
  were live-verified; see `docs/PROTOCOL.md` §7. This is not an end-user WLAN
  acceptance claim: client association, DHCP, traffic forwarding, tagged VLAN
  observation, WLAN mutation/deletion, multi-radio coverage, loss/recovery,
  and factory-reset/re-adoption remain release-gated. Use the repeatable
  evidence matrix in `docs/WLAN-ACCEPTANCE-6.8.2.15592.md`; do not describe
  unrun rows as passed.
- Admin listener remains plain HTTP (token auth); native admin TLS will not be
  implemented. Use an HTTPS reverse proxy when the admin API must be reached
  remotely, and keep the direct listener on a trusted network when it is
  exposed at all.

### Limitations

- **No jar-anchored differential test harness.** Byte-exactness claims are
  grounded in bytecode citation, not yet in an automated golden-comparison
  against captures from a real classic controller (FID-57).
- **Single-process store (FID-63).** The data directory is guarded by an
  exclusive advisory lock taken at startup; a second controller process
  against the same `--data-dir` fails fast ("data directory … is already
  in use") instead of racing JSON writes.
- **Plaintext inform mode (`--allow-plaintext-inform`).** The response to a
  re-key push echoes the device's *current* authkey as cleartext on the wire.
  Opt-in flag for a reason; trusted lab segments only (FID-42).
- **`system.analytics.status` is not emitted.** The classic controller emits
  this system_cfg row only when the device reports analytics-toggle support
  (`Device.supportAnalyticsToggle()` — model capability + minimum firmware
  version gate, tmpwork/javap/com__ubnt__data__Device.txt:7552-7576). Not yet in
  the open-unifi builder (FID-72).
