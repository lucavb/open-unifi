// Package systemcfg is the system_cfg RENDERER (CONTEXT.md: decision
// modules): the pure producer of config text from a device, the WLANs, and
// site facts. It reads nothing else and mutates nothing — credential-cache
// writes come back as Result.CredentialDeltas values the adapter applies,
// and diagnostics come back as Result.Warnings/Alerts values the adapter
// logs; the renderer itself never logs and never takes a logger.
//
// The emission contract is documented in docs/PROTOCOL-mgmt.md §3 and
// docs/PROTOCOL-systemcfg-wireless.md. Factory-baseline rows preserve
// unmanaged sections during full-config replacement; see the renderer
// comments and WLAN-ACCEPTANCE-6.8.2.15592.md for the apply constraints.
package systemcfg

import (
	"errors"
	"fmt"
	"strings"

	"github.com/lucavb/open-unifi/internal/configtext"
	"github.com/lucavb/open-unifi/internal/store"
	"github.com/lucavb/open-unifi/internal/wireless"
)

// SiteFacts are the per-render inputs that are not read from the device
// record: controller URL and the WLAN envelope snapshot. Regulatory
// country, SSH public keys, and SSH password come from store.Device.
type SiteFacts struct {
	// ControllerURL is the configured controller base URL. Empty means
	// "not overridden" (nothing in system_cfg derives from it today; it is
	// carried for symmetry with the site-facts definition and future rows).
	ControllerURL string

	// WLANs is the current WLAN envelope (the engine's per-decision
	// snapshot, so the drift hash and the rendered config always agree).
	WLANs []wireless.Wlan
}

// Result is one completed render.
type Result struct {
	// Text is the rendered system_cfg blob.
	Text string

	// Warnings are the renderer's debug-level diagnostics; the adapter logs
	// them at debug with the same wording.
	Warnings []string

	// Alerts are warn-level diagnostics (for example, skipped injected rows,
	// partial ethernet inventory, or WPA-EAP without RADIUS). Where and Key
	// are set for row-specific diagnostics; other alerts contain only Msg.
	Alerts []Alert

	// CredentialDeltas contains SSH password-cache updates. The renderer does
	// not mutate the device; the adapter applies these in its store update.
	// Absent entries mean the cached hash already matched.
	CredentialDeltas map[string]string
}

// Alert is one warn-level renderer diagnostic. Where and Key identify a
// skipped config row when applicable; message-only alerts leave them empty.
type Alert struct {
	Msg   string
	Where string
	Key   string
}

// defaultSSHPassword is the site's default SSH password (docs §7:
// x_ssh_password default "ubnt").
const defaultSSHPassword = "ubnt"

// DefaultRegulatoryCountryCode is the render default when the device's
// regulatory_country_code admin field is unset (0).
const DefaultRegulatoryCountryCode = 840

// render carries one render's accumulated outputs (warnings-as-values and
// credential-cache deltas) plus the resolved site facts.
type render struct {
	facts         SiteFacts
	countryCode   int
	sshPublicKeys []PublicKey
	warnings      []string // debug-level diagnostics (Result.Warnings)
	alerts        []Alert  // warn-level diagnostics (Result.Alerts)
	deltas        map[string]string
	// dasDadStatusDone is the jar's cross-wlan once-flag for the
	// radius.dad.status/dad.port block: initialized once per device render
	// (zero value), advancing only when the dad block emits (jar local 19,
	// int offsets 1435-1439 / 231-232 / 2901).
	dasDadStatusDone bool
}

// lineWriter returns the injection-guarded writer; newline-injected rows are
// collected as structured warn-level alerts (the renderer never logs).
func (rd *render) lineWriter(b *strings.Builder, where string) func(k, v string) {
	return configtext.LineWriter(func(where, key string) {
		rd.alerts = append(rd.alerts, Alert{
			Msg:   "config blob: row skipped, newline in value",
			Where: where,
			Key:   key,
		})
	}, b, where)
}

// Render produces the system_cfg text for the device record from the site
// facts alone: it computes the provisioning plan from (d, facts.WLANs) —
// the same one constructor every other consumer uses — and renders from it.
// An error aborts the whole provisioning push (FID-23) — the caller must
// answer the inform with the noop path instead of persisting/shipping
// partial config.
//
// Wireless/aaa and vlan/bridge/netconf coverage lives in
// docs/PROTOCOL-systemcfg-wireless.md and the wireless renderer;
// bandsteering and snmp remain uncited and must NOT be invented here.
// The capture-owned model-class sections (step 4a) are not invented: each
// row is pinned to docs/evidence/U7LT-6.8.2.15592.
func Render(d store.Device, facts SiteFacts) (Result, error) {
	return RenderWithPlan(d, facts, wireless.PlanProvisioning(d, facts.WLANs))
}

// RenderWithPlan is the engine-threaded render entry: instead of computing
// the provisioning plan from (d, facts.WLANs) itself, it emits from the plan
// the adoption engine computed for the same record and envelope snapshot, so
// the renderer's rows and the drift hash the decision compared share ONE
// computation. Inside THIS entry the plan is the sole wireless input:
// facts.WLANs is not read for the wireless sections at all (Render's own
// door above is the only site that passes facts.WLANs into a plan), so a
// mismatched facts.WLANs cannot leak second-half rows into a
// plan-consistent render — pinned in-package by
// TestRenderWithPlanIgnoresFactsWLAN.
// See the wireless section's emission notes in wireless.go.
func RenderWithPlan(d store.Device, facts SiteFacts, plan wireless.ProvisioningPlan) (Result, error) {
	country := d.RegulatoryCountryCode
	if country == 0 {
		country = DefaultRegulatoryCountryCode
	}
	keys, err := parseDeviceSSHPublicKeys(d.SSHPublicKeys)
	if err != nil {
		return Result{}, err
	}
	rd := &render{facts: facts, countryCode: country, sshPublicKeys: keys}
	var b strings.Builder
	line := rd.lineWriter(&b, "system_cfg")
	raw := func(l string) {
		if l != "" {
			b.WriteString(l)
			if !strings.HasSuffix(l, "\n") {
				b.WriteString("\n")
			}
		}
	}

	// 1/unifi-zone. Section head order (bytecode int.txt:17208-17216, the
	// AP top-level else-branch): the real controller emits `# unifi` FIRST
	// (int.Ó00000(sb,Device,Setting) = String's unifi writer + cfgcap_info
	// appended), THEN `# system` (int.Ø00000 semantics), THEN `# users`.
	// config_String unifi pair array — String.txt:1851-1897 — fixes the
	// unifi row order below.
	b.WriteString("# unifi\n")
	line("unifi.version", "0.1.0-dev")
	// Anonymous ids turn on only when present in the record; reporterid
	// mirrors the controller anonymous id (same source in the jar); siteid
	// carries the device's site name (getSiteId always set there; our
	// fallback is the "default" site) — FID-17. Row order per the pair
	// array: version, anonymous_controller_id, anonymous_site_id,
	// reporterid, siteid (String.txt:1851-1897).
	if v, ok := d.Extra[store.AnonymousControllerIDKey].(string); ok && v != "" {
		line("unifi.anonymous_controller_id", v)
	}
	if v, ok := d.Extra[store.AnonymousSiteIDKey].(string); ok && v != "" {
		line("unifi.anonymous_site_id", v)
	}
	if v, ok := d.Extra[store.AnonymousControllerIDKey].(string); ok && v != "" {
		// reporterid = the very same controller anonymous id.
		line("unifi.reporterid", v)
	}
	line("unifi.siteid", configtext.SiteRef(d))
	// unifi.idp — tail of String's unifi writer (String.txt:1898+,
	// com__ubnt__service__config__String.txt:1899-1902): the bytecode pushes
	// iconst_1, i.e. Setting.is("unifi_idp_enabled", true) — the JAR DEFAULT
	// is ENABLED (which also emits the unifi.mcip/unifi.key rows that we do
	// not carry). We deliberately emit `disabled` anyway: we have no IDP
	// feature, and the device validator ignores the row. This is a RECORDED
	// DEVIATION from the real builder (docs agent tracks it in the §12
	// deviation table); do not "fix" it back to enabled silently.
	line("unifi.idp", "disabled")
	// unifi.cfgcap_info — the `int` override appends it right after calling
	// the base unifi writer (int.txt:16600-16630: "0x" +
	// Integer.toHexString(Ô00000())). The capability int (int.Ô00000()I,
	// int.txt:5332-5387) splits the CONTROLLER version: major ≤ 2 → 0x0,
	// v3.0–3.2 → 0x3, v3.3+/v4+ → 0x7. Our advertised version is the
	// placeholder "0.1.0-dev", which would compute 0x0 — deliberately NOT
	// derived from it: we emit the literal 0x7 matching every modern real
	// controller (v3.3+, the only value this firmware has ever been paired
	// with). ubntconf reads it on the device via
	// get_uint32(cfg, 0, "unifi.cfgcap_info") — absent/0 can zero the
	// plugin layer's capability gating
	// (docs/AP-FIRMWARE-APPLY-PATH.md §6).
	line("unifi.cfgcap_info", "0x7")

	// 2. # system — deliberately OMITTED. The real builder skips the
	//    timezone rows when the site locale is absent (PROTOCOL-mgmt.md
	//    §3 step 2) and our site carries no locale; the factory baseline
	//    (/tmp/harness/ap-forensics/tmp/system.cfg) has no system rows
	//    either. The system_cfg apply is a full-config replacement, so
	//    emitting rows here would DELETE-or-CHANGE a section the running
	//    config does not carry and restart the system plugin for nothing.
	//    Minimal-diff policy: /tmp/harness/minimal-diff-spec.md.

	// 3. # users — config_String.java §197-206 / PROTOCOL-systemcfg-Config.
	//    Real device order (int.txt:17208-17216): unifi → system → users.
	users1pw, uerr := rd.usersPasswordHash(d)
	if uerr != nil {
		return Result{}, uerr
	}
	b.WriteString("# users\n")
	line("users.status", "enabled")
	line("users.1.name", "ubnt")
	line("users.1.password", users1pw)
	line("users.1.status", "enabled")
	line("users.2.name", "nobody")
	line("users.2.password", "x")
	line("users.2.shell", "/bin/false")
	line("users.2.status", "enabled")

	// 3b. `# mgmt` ledbar block — HEADERLESS, between `# users` and the
	//     wireless compound, exactly where the real builder emits it
	//     (int.txt:17221 calls config_String.Ò00000 right after the users
	//     writer; the block itself is String.txt:2566-2745). Rows, order,
	//     and conditions live in ledbar.go — every row cites the packet
	//     there; the block is absent for models without the ledbar
	//     hardware-capability bit (String.txt:2571-2574).
	rd.emitLedBar(line, d)

	// 4. Wireless/VLAN compound (docs/PROTOCOL-systemcfg-wireless.md):
	// `# wlans (radio)` + radio.<n>/virtual + aaa.<n>/wireless.<n> vaps +
	// `# vlan`/`# bridge`/`# netconf`/`# dhcpc` wiring. Real section order
	// per PROTOCOL-mgmt.md §3 puts this before the sshd/syslog ones.
	rd.emitWirelessCfg(&b, plan, d)

	// 4a. Official-push model-class sections. The decompiled jar has
	//     writers for some of these whose row-level shapes are not
	//     recovered (§3 step 7's plan-driven qos, step 9's
	//     resolv/iptables), and none at all for others (mark, mac acl,
	//     switch — no such sections in PROTOCOL-mgmt.md §3). The authority
	//     for these rows is the official 6.8.x controller push at exactly
	//     this firmware line, as recorded in the vendored U7LT capture
	//     (docs/evidence/U7LT-6.8.2.15592/base.cfg), not the jar.
	//     Per-section row order is the capture's; whole-document section
	//     order stays the live-proven one (recorded residual,
	//     docs/PROTOCOL-systemcfg-system.md). Full inventory + gates +
	//     follow-ups: docs/PROTOCOL-systemcfg-system.md.

	// # mark — packet-mark metadata the firewall ruleset consumes.
	// Gated on the device's wifi_caps bit 19 (hasWifiCapability(0x80000),
	// the Marks capability). The bench U7PG2 reports the bit; the U7LT
	// capture carries the mark rows but no caps words. base.cfg:46-57.
	if hasCap(d.Extra, "wifi_caps", 0x80000) {
		b.WriteString("# mark\n")
		line("mark.1.name", "guest")
		line("mark.1.bits", "2")
		line("mark.1.shift", "30")
		line("mark.1.location", "skb")
		line("mark.2.name", "vapid")
		line("mark.2.bits", "5")
		line("mark.2.shift", "11")
		line("mark.2.location", "ubnt")
		line("mark.3.name", "associd")
		line("mark.3.bits", "11")
		line("mark.3.shift", "0")
		line("mark.3.location", "ubnt")
	}

	// # qos — the official controller enables per-usergroup rate limits
	// only when a usergroup carries them; none are modeled here, so the
	// no-limits shape is the only one rendered. base.cfg:58.
	b.WriteString("# qos\n")
	line("qos.status", "disabled")

	// # mac acl — per-VAP MAC filtering and lock-to-AP enforcement. This
	// controller delivers blocked clients on the mgmt_cfg blocked_sta
	// wire (adoption/blockedsta.go), not through system_cfg macacl rows,
	// and no per-VAP MAC filter lists are modeled, so the zero-blocks
	// shape is the only one rendered. The capture shows that zero-block
	// shape (base.cfg:71).
	b.WriteString("# mac acl\n")
	line("macacl.status", "disabled")

	// 4b. Factory-baseline echo sections. Applying system_cfg replaces the
	// full config, and fast-apply restarts a plugin whenever its parsed
	// section changes—including when rows are deleted. Echo unmanaged
	// baseline rows to avoid restarting plugins for sections this renderer
	// does not own. These are device-class constants, not controller state;
	// change them only with a validated device apply. See
	// docs/AP-FIRMWARE-APPLY-PATH.md and WLAN-ACCEPTANCE-6.8.2.15592.md.

	// # connectivity (§3 step 7 — mac/connectivity overrides). The
	// plugin restarts the uplink-monitor inittab entry when this section
	// changes; the echo keeps it quiet. uplink_eth follows the same eth
	// inventory as the bridge writer; uplink_wds is the last radio slot
	// (the 5g vap used for wireless uplink; factory ath1).
	b.WriteString("# connectivity\n")
	line("connectivity.status", "enabled")
	line("connectivity.uplink_bridge", mgmtDevOf(d))
	ethIfaces, _ := ethPortNames(d)
	line("connectivity.uplink_eth", ethIfaces[0])
	line("connectivity.uplink_wds", fmt.Sprintf("ath%d", len(wireless.StoredRadios(d))-1))

	// # syslog (§3 step 8) — factory echo.
	b.WriteString("# syslog\n")
	line("syslog.status", "enabled")
	line("syslog.file", "/var/log/messages")
	line("syslog.level", "8")
	line("syslog.remote.status", "disabled")
	line("syslog.remote.ip", "192.168.1.1")
	line("syslog.remote.port", "514")
	line("syslog.rotate", "1")
	line("syslog.size", "200")

	// sshd rows — config_String.java §309-337 defaults: SSH on, password
	// auth on, wildcard bind off, no injected keys, mgmt interface bound.
	// FID-20: these rows carry NO "# sshd" section header in the classic
	// builder (no such literal exists in int/String). hooksite: real mgmt
	// dev is model-specific (record pass-through Extra["mgmt_dev"] allowed
	// as the admin escape hatch).
	line("sshd.status", "enabled")
	line("sshd.auth.passwd", "enabled")
	line("sshd.1.status", "enabled")
	line("sshd.1.ifname", mgmtDevOf(d))
	// sshd.auth.key.<n>.* — the authorized-key row family (firmware:
	// string cluster 0x0063bd40-0x0063be80; line format "%s %s %s\n"
	// written to /etc/dropbear/authorized_keys @0x0063f19c). Row order per
	// the jar's format strings (com.ubnt.service.config.String,
	// String.txt:2849-2911): status, value, type, comment — matched
	// byte-exactly even though the device sorts rows at boot. 1-based, in
	// slice order, NO dedup. Without keys nothing is emitted (zero rows =
	// byte-identical to the pre-feature render, pinned in render_test);
	// the comment row is only emitted when non-empty, matching the
	// firmware's three-field line writer. NOT yet live-bench-validated —
	// a live-validated apply is owed before these rows are treated as
	// trusted (render.go minimal-diff policy; docs §13).
	for i, k := range rd.sshPublicKeys {
		n := i + 1
		line(fmt.Sprintf("sshd.auth.key.%d.status", n), "enabled")
		line(fmt.Sprintf("sshd.auth.key.%d.value", n), k.Value)
		line(fmt.Sprintf("sshd.auth.key.%d.type", n), k.Type)
		if k.Comment != "" {
			line(fmt.Sprintf("sshd.auth.key.%d.comment", n), k.Comment)
		}
	}

	// # route + # ntpclient (real builder: §3 step 9) — factory echo.
	b.WriteString("# route\n")
	line("route.status", "enabled")
	line("route.1.status", "enabled")
	line("route.1.devname", mgmtDevOf(d))
	line("route.1.ip", "224.0.0.0")
	line("route.1.netmask", "3")

	// # resolv — resolver section the official push carries directly
	// after route (base.cfg:75-78: route.status at 75, the resolv rows at
	// 76-78). The controller-driven rows this site model does not carry —
	// resolv.host.<n>.name (the device name), resolv.nameserver.<n>.ip,
	// resolv.search — are not classified by the capture (classes.txt
	// lists only resolv.status and resolv.nameserver.N.status, both
	// model-class); their shape comes from rust-apctl system.rs:381-393
	// and is a recorded residual (docs/PROTOCOL-systemcfg-system.md §5).
	// The model-class shape is status=enabled plus two disabled
	// nameserver slots.
	b.WriteString("# resolv\n")
	line("resolv.status", "enabled")
	line("resolv.nameserver.1.status", "disabled")
	line("resolv.nameserver.2.status", "disabled")

	b.WriteString("# ntpclient\n")
	line("ntpclient.status", "enabled")
	line("ntpclient.1.status", "enabled")
	line("ntpclient.1.server", "0.ubnt.pool.ntp.org")

	// Sections the real builder NEVER emits (PROTOCOL-mgmt.md §3 has no
	// mgmt/dhcpd/httpd/ebtables writers) but the factory baseline
	// carries: omitting them would DELETE the rows from the running
	// config (full-config replacement) with unknown effects — e.g.
	// mgmt.discovery.status gates the discovery announces, and the
	// ebtables row is the EAPOL broute rule on the first vap slot.
	// Factory echo = zero parsed diff = zero plugin restarts.
	//
	// Never echo mgmt.is_default: the firmware boot guard treats
	// mgmt.is_default=true as a request to restore the factory template,
	// dropping provisioned WLAN rows. The real controller emits no such row.
	b.WriteString("# ebtables\n")
	line("ebtables.status", "enabled")
	// ebtables.add_vlan.status — official-push row between the status and
	// the rule rows (base.cfg:79-80, rust-apctl net.rs:210-218): the
	// official controller disables the add-VLAN ebtables path for APs.
	// Value capture-pinned.
	line("ebtables.add_vlan.status", "disabled")
	line("ebtables.1.cmd", "-t broute -A BROUTING -p 0x888e -i ath0 -j DROP")
	line("mgmt.discovery.status", "enabled")
	line("mgmt.flavor", "ace")
	line("dhcpd.status", "disabled")
	line("dhcpd.1.status", "disabled")
	line("httpd.status", "disabled")

	// Official-push filtering-subsystem sections (base.cfg:81-85): all
	// five disabled for APs. ip6tables rides the iptables section header;
	// redirector/ipset/dnsmasq get their own. The jar has a mark-based
	// iptables writer (§3 step 9) whose shape was never recovered;
	// redirector/ipset/dnsmasq have no jar writer at all — the capture
	// owns the zero-state shapes.
	b.WriteString("# iptables\n")
	line("iptables.status", "disabled")
	line("ip6tables.status", "disabled")
	b.WriteString("# redirector\n")
	line("redirector.status", "disabled")
	b.WriteString("# ipset\n")
	line("ipset.status", "disabled")
	b.WriteString("# dnsmasq\n")
	line("dnsmasq.status", "disabled")

	// # switch — the AP-class switch block (base.cfg:86-91). The hardware
	// switch exists (device reports fw_caps bit 4, the Switch capability)
	// but nothing about it is managed: status/vlan/jumboframes/dot1x stay
	// at the capture-pinned disabled values, and each resolved eth
	// interface gets its default name and opmode (overrides are a USW-lane concern; no
	// port_overrides are modeled). Port inventory follows the same eth
	// resolver as connectivity.uplink_eth above (ethernet_table → if_table
	// → uplink → "eth0"); the captured 1-port U7LT carries exactly one
	// switch.port.1 pair. Absent capability → no section at all (gate bit
	// per rust-apctl's cap table).
	if hasCap(d.Extra, "fw_caps", 0x10) {
		b.WriteString("# switch\n")
		line("switch.status", "disabled")
		line("switch.vlan.status", "disabled")
		line("switch.jumboframes", "disabled")
		line("switch.dot1x.status", "disabled")
		for i := range ethIfaces {
			n := i + 1
			line(fmt.Sprintf("switch.port.%d.name", n), fmt.Sprintf("Port %d", n))
			line(fmt.Sprintf("switch.port.%d.opmode", n), "switch")
		}
	}

	// Do not add further unowned sections. The rows above are owned with
	// evidence: jar-derived rows carry packet citations, and the 4a /
	// iptables-family / switch sections are proven by the vendored
	// official-push capture (docs/evidence/U7LT-6.8.2.15592), which
	// satisfies the factory-baseline half of their contract. The
	// live-apply half for every 4a / iptables-family / switch row remains
	// an open obligation on the bench U7PG2
	// (WLAN-ACCEPTANCE-6.8.2.15592.md §official-push closure).
	// Configured sshd.auth.key rows are firmware-derived but still
	// require a device-validated apply (WLAN-ACCEPTANCE-6.8.2.15592.md
	// §13).

	// 5. The admin "config.system_cfg.<idx>" passthrough lines
	//    (config_String.java §appendix: raw pre-formatted lines). FID-62:
	//    emitted without any "# misc" section header row.
	if extra, ok := d.Extra[store.SystemCfgExtraLinesKey].([]any); ok {
		for _, v := range extra {
			if l, ok := v.(string); ok {
				raw(l)
			}
		}
	}
	return Result{
		Text:             b.String(),
		Warnings:         rd.warnings,
		Alerts:           rd.alerts,
		CredentialDeltas: rd.deltas,
	}, nil
}

// usersPasswordHash selects and derives the users.1.password value for the
// record (config_String §nine-branch: String.txt §1985-2006):
//
//	supportsSsh() && supportsSha512Password() → $6$ SHA-512 crypt (L.ÔO0000)
//	supportsSsh() && !supportsSha512Password() → $1$ MD5 crypt (L.õ00000)
//	!supportsSsh() → DES crypt — unreachable for our inform-driven model set
//	(fw_caps-bearing APs/switches), deliberately not implemented.
//
// supportsSha512Password() = hasCapability(1024) — `(fw_caps & n) == n`
// with a 0 default when the record doesn't report fw_caps (Device.java) —
// or the UDM/firewall device type, which we don't model (flagged: no
// device-type table in this MVP).
//
// LOCKED CONTRACT (per-device SSH password, store.Device.SSHPassword):
// Empty record password = stop managing. The render reuses the last hash
// the controller pushed — a byte-stability device, exactly like the
// official controller's x_ssh_sha512passwd cache. A device whose actual
// password diverged (factory reset, out-of-band change) re-acquires the
// last controller-pushed password at its next full provisioning. No cache
// ⇒ factory-default ubnt row (fresh salt, converges byte-stably after the
// delta applies). A non-empty record password follows the classic rules:
// reuse the cached crypt iff it matches the effective password, else a
// fresh hash plus a CREDENTIAL DELTA (the jar writes
// x_ssh_sha512passwd/x_ssh_md5passwd into its site setting so repeated
// pushes are byte-identical). Verbatim reuse is format-GATED: only a
// well-formed crypt string of that family (sha512CacheFormatRx /
// md5CacheFormatRx) is trusted unwritten — anything else falls through to
// the no-cache path. The unset branch lives INSIDE each family arm: a
// sha512 device must never be pinned by a stray md5 cache (and vice
// versa). The renderer never mutates the record — the adapter applies the
// delta inside its read-modify-write cycle.
// FID-23: generation failure or an empty value fails the whole call — the
// classic Crypt.crypt exceptions propagate out of the config build, and a
// degraded/empty row must never ship silently.
func (rd *render) usersPasswordHash(d store.Device) (string, error) {
	if !supportsSha512Password(d) {
		cached, _ := d.Extra[store.SSHMd5PasswdKey].(string)
		if d.SSHPassword == "" {
			// Unset = stop managing: reuse the last controller-pushed
			// md5 row verbatim when it is well-formed; otherwise the
			// no-cache path (fresh factory-default ubnt hash + delta).
			if md5CacheFormatRx.MatchString(cached) {
				return cached, nil
			}
			fresh, err := md5Crypt(defaultSSHPassword)
			if err != nil {
				return "", fmt.Errorf("users.1 md5 password: %w", err)
			}
			if fresh == "" {
				return "", errors.New("users.1 md5 password generated empty")
			}
			if rd.deltas == nil {
				rd.deltas = map[string]string{}
			}
			rd.deltas[store.SSHMd5PasswdKey] = fresh
			return fresh, nil
		}
		if cached != "" && md5CryptMatches(d.SSHPassword, cached) {
			return cached, nil
		}
		fresh, err := md5Crypt(d.SSHPassword)
		if err != nil {
			return "", fmt.Errorf("users.1 md5 password: %w", err)
		}
		if fresh == "" {
			return "", errors.New("users.1 md5 password generated empty")
		}
		if rd.deltas == nil {
			rd.deltas = map[string]string{}
		}
		rd.deltas[store.SSHMd5PasswdKey] = fresh
		return fresh, nil
	}
	cached, _ := d.Extra[store.SSHSha512PasswdKey].(string)
	if d.SSHPassword == "" {
		// Unset = stop managing: reuse the last controller-pushed sha512
		// row verbatim when it is well-formed; otherwise the no-cache
		// path (fresh factory-default ubnt hash + delta).
		if sha512CacheFormatRx.MatchString(cached) {
			return cached, nil
		}
		fresh, err := sha512Crypt(defaultSSHPassword)
		if err != nil {
			return "", fmt.Errorf("users.1 sha512 password: %w", err)
		}
		if fresh == "" {
			return "", errors.New("users.1 sha512 password generated empty")
		}
		if rd.deltas == nil {
			rd.deltas = map[string]string{}
		}
		rd.deltas[store.SSHSha512PasswdKey] = fresh
		return fresh, nil
	}
	if cached != "" && sha512CryptMatches(d.SSHPassword, cached) {
		return cached, nil
	}
	fresh, err := sha512Crypt(d.SSHPassword)
	if err != nil {
		return "", fmt.Errorf("users.1 sha512 password: %w", err)
	}
	if fresh == "" {
		return "", errors.New("users.1 sha512 password generated empty")
	}
	if rd.deltas == nil {
		rd.deltas = map[string]string{}
	}
	rd.deltas[store.SSHSha512PasswdKey] = fresh
	return fresh, nil
}

// supportsSha512Password mirrors Device.supportsSha512Password(): the
// fw_caps SHA-512 bit (0x0400); a record that does not report the field
// evaluates to capability 0 (jar X.getInt default) → the $1$ branch.
func supportsSha512Password(d store.Device) bool {
	return hasCap(d.Extra, "fw_caps", 0x400)
}

// supportsDasDad mirrors the DAS/DAD gate's device capability arm:
// hasCapability(1048576) — the fw_caps 0x100000 bit (main-writer
// offsets 1500-1539; accessor semantics per supportsSha512Password
// above). A record that does not report fw_caps evaluates to
// capability 0: the jar then skips every das/dad row, silently.
func supportsDasDad(d store.Device) bool {
	return hasCap(d.Extra, "fw_caps", 0x100000)
}
