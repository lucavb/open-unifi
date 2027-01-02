package systemcfg

// Wireless system_cfg emission — byte-verified schema, THE contract is
// docs/PROTOCOL-systemcfg-wireless.md (§1 header block, §2 indexing,
// §3 radio rows, §4 aaa rows, §5 wireless rows, §6 VLAN wiring, §7 worked
// example, §8 admin-API mapping).
//
// Structural facts baked in here:
//   - disabled WLANs are dropped with no trace (F.super line 44) — absence
//     is the disabled signal, no `status=disabled` row ever exists;
//   - `radio.<n4>` is 1-based per radio sorted by `name`;
//   - `aaa.<n>`/`wireless.<n>` share one 1-based counter across all vaps in
//     radio-sorted order; the madwifi devname is `ath<N>` with a GLOBAL
//     0-based counter that keeps counting across radios/wlans;
//   - `wireless.<n>.security` is LITERAL "none" even for WPA — the actual
//     security lives in `aaa.<n>.wpa.*` rows only;
//   - the `# vlan`/`# bridge`/`# netconf`/`# dhcpc` blocks have their own
//     counters, independent of the vap counters.

import (
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/lucavb/open-unifi/internal/store"
	"github.com/lucavb/open-unifi/internal/wireless"
)

// wlanEnvelopeShape is a work-in-progress marker for the band model.
const (
	// fallbackPsk is the classic getWpaPreSharedKey() fallback
	// (WlanConf.java §308-311), mirrored "in shape" per the contract; it is
	// unreachable for wpa-p because the admin API enforces >= 8 chars.
	fallbackPsk = "letmeinnow"

	// defaultEthIface is the last-resort fallback uplink iface for `# vlan`
	// rows when the record carries NO eth inventory at all (ethPortNames);
	// with an inventory the emitted names come from ethernet_table, else from
	// the ethN names in if_table, else from the learned uplink.
	defaultEthIface = "eth0"
)

// mgmtDevOf resolves the device's mgmt interface name for system_cfg rows
// (admin escape hatch Extra["mgmt_dev"], else the classic br0 — same shape
// as the sshd.1.ifname resolver in server.go).
func mgmtDevOf(d store.Device) string {
	if v, ok := d.Extra[store.MgmtDevKey].(string); ok && v != "" {
		return v
	}
	return "br0"
}

// ---- emission -------------------------------------------------------------

// emitWirelessCfg appends the whole wireless/VLAN compound to b: the
// `# wlans (radio)` block (header + radio.<n4> rows + virtual rows), all
// per-vap `aaa.<n>`/`wireless.<n>` rows, then `# vlan`, `# bridge`,
// `# netconf` (mgmt netconf.1 + br0.<vid> instances) and `# dhcpc`.
//
// The wireless rows come from the plan the caller threads in
// (wireless.PlanProvisioning — the engine's per-decision value, or the one
// Render computes from facts.WLANs): the renderer is one of the plan's
// consumers, not a second computation door.
func (rd *render) emitWirelessCfg(b *strings.Builder, plan wireless.ProvisioningPlan, d store.Device) {
	if skipped := wireless.UnknownBandRadios(d); skipped > 0 {
		// Diagnosability (fix 4): skipping unknown band tokens (real token
		// set na/ng/6e/scan) is correct behavior, but a table of all-unknown
		// tokens silently drops every WLAN — say so once per planning pass.
		rd.warnings = append(rd.warnings, fmt.Sprintf("wireless provision: skipped %d radio(s) with unrecognized band token "+
			"(known provisioning bands: na, ng; real tokens also include 6e/scan)", skipped))
	}
	vaps, radios := plan.Vaps, plan.Radios
	if len(radios) == 0 {
		// doc §1 int §489-493 variant.
		b.WriteString("# no wlan provisioned as no radio found\n")
		b.WriteString("radio.status=disabled\n")
		// The mcad validator requires netconf.1.status unconditionally
		// (emitNetconfSection doc), even on the no-radio variant — the
		// vlan/bridge/dhcpc sections stay absent here by design.
		rd.emitNetconfSection(b, d, []int{})
		return
	}

	line := rd.lineWriter(b, "wireless-radio")

	// Admin-owned radio intent (CONTEXT.md trust policy): per-radio
	// channel/txpower values the admin set, overriding the device echo at
	// emission time. The rows themselves are the byte-verified §3 rows —
	// intent only picks the VALUE, never the row shape or order; where a
	// row has no intent the radio_table echo survives verbatim. The
	// txpower_mode row is deliberately NEVER intent-driven (its admin-side
	// semantics are unrecovered from the jar; documented omission,
	// docs/PROTOCOL-systemcfg-wireless.md §8).
	intent := wireless.RadioIntents(d)

	// Header block (int §488-497 / doc §1) — country is explicitly configured,
	// with the compatibility default applied by ValidateConfig.
	// override from site settings we do not carry yet → "disabled".
	b.WriteString("# wlans (radio)\n")
	line("radio.status", "enabled")
	line("radio.countrycode", strconv.Itoa(rd.countryCode))
	line("aaa.status", "enabled")
	line("wireless.status", "enabled")
	line("radio.outdoor", "disabled")

	// radio.<n4> rows (doc §3, worked-example row order), then the per-vap
	// virtual companion rows for vapIdxOnRadio > 0 (doc §536-542).
	for i, r := range radios {
		n := i + 1
		prefix := fmt.Sprintf("radio.%d.", n)
		line(prefix+"phyname", r.Name)
		line(prefix+"ack.auto", "disabled")
		line(prefix+"acktimeout", "64")
		line(prefix+"ampdu.status", "enabled")
		line(prefix+"clksel", "1")
		line(prefix+"countrycode", strconv.Itoa(rd.countryCode))
		line(prefix+"cwm.enable", "0")
		line(prefix+"cwm.mode", "0")
		line(prefix+"forbiasauto", "0")
		// channel/txpower: admin intent wins where set, else the §3 echo
		// (radio_table `channel` default "0" = auto, `tx_power` default
		// "auto"). Both values flow through the same newline guard.
		line(prefix+"channel", intentOr(intent[r.Name].Channel, wireless.JSONStr(r.Raw, "channel", "0")))
		line(prefix+"backup_channel", wireless.JSONStr(r.Raw, "backup_channel", "0"))
		// chanWidth resolver (devmgr c javap 1242-1298): width =
		// min(countryLimit, ht cap (ng→20 / na→40), device caps). All three
		// floors resolve to 20 on ng and 40 on na for U7PG2 defaults, so
		// the emitted ieee_mode is the static "11nght20"/"11naht40" pair
		// (FID-3; supersedes the doc §9 UNRESOLVED note).
		if r.Band == "na" {
			line(prefix+"ieee_mode", "11naht40")
		} else {
			line(prefix+"ieee_mode", "11nght20")
		}
		line(prefix+"mode", "master")
		line(prefix+"rate.auto", "enabled")
		line(prefix+"rate.mcs", "auto")
		line(prefix+"rfscan", boolStr(wireless.JSONBool(r.Raw, "spectrum_enabled")))
		line(prefix+"bcmc_l2_filter.status", "enabled")
		line(prefix+"bgscan.status", "disabled")
		line(prefix+"antenna.gain", antennaGain(r.Raw))
		line(prefix+"antenna", wireless.JSONStr(r.Raw, "antenna_id", "-1"))
		line(prefix+"txpower_mode", wireless.JSONStr(r.Raw, "tx_power_mode", "auto"))
		line(prefix+"txpower", intentOr(intent[r.Name].Txpower, wireless.JSONStr(r.Raw, "tx_power", "auto")))
		line(prefix+"hard_noisefloor.status", "disabled")
		// acsdfs: automatic-channel-selection DFS allowance. Official push
		// shape (vendored U7LT capture at this firmware line, base.cfg:35):
		// na radio only, between the antenna family and the per-vap status
		// rows; ng radios carry no row. Gated on the wifi_caps2 bit 4
		// capability. The VALUE is the controller's per-radio DFS setting
		// (radio_ai `na` dfs_enabled — rust-apctl wlan.rs:341,438); no such
		// knob is modeled here and the capture value is `disabled`, so the
		// value is capture-pinned. The band gate is a one-capture
		// hypothesis (documented residual,
		// docs/PROTOCOL-systemcfg-system.md).
		if r.Band == "na" && hasCap(d.Extra, "wifi_caps2", 0x10) {
			line(prefix+"acsdfs", "disabled")
		}
		// per-vap devname/status rows (int offsets 1141-1432): emitted for
		// EVERY vap walking this radio — plain `radio.<n>` prefix for
		// vapIdxOnRadio 0, `radio.<n>.virtual.<vapIdxOnRadio>` for the
		// radio's second+ member (FID-5).
		vIdx := 0
		for _, v := range vaps {
			if v.RadioN != n {
				continue
			}
			p := prefix
			if vIdx > 0 { // vapIdxOnRadio > 0 → virtual companion prefix
				p += "virtual." + strconv.Itoa(vIdx) + "."
			}
			line(p+"devname", "ath"+strconv.Itoa(v.AthN))
			line(p+"status", "enabled")
			if vIdx > 0 {
				// virtual companions carry a mode row too (official push;
				// the first-on-radio vap takes its mode from the radio's
				// own radio.<n>.mode=master above, so no companion row —
				// rust-apctl wlan.rs:486-495). deltas.json radio:6 is
				// consistent with this shape — one added both-band
				// network on a site that already has one adds 3 rows per
				// radio, not 2 — and pins the row's presence; the value
				// is rust-apctl's.
				line(p+"mode", "master")
			}
			vIdx++
		}
	}

	// Per-vap aaa.<n> + wireless.<n> rows, radio-sorted order (doc §4/§5).
	// Device capability bits come from the RECORD's `wifi_caps` field
	// (Device.hasWifiCapability(int) javap: (wifi_caps & mask) == mask —
	// NOT fw_caps; X.getInt default 0 when the field is absent, so an
	// unreported wifi_caps means every capability is_UNSUPPORTED). FID-15.
	openHostapd := hasCap(d.Extra, "wifi_caps", 0x2000)  // supportOpenHostapd() = bit 0x2000 (Device §7696-7704)
	bgaFilterCap := hasCap(d.Extra, "wifi_caps", 0x40)   // hasWifiCapability(64) (FID-51)
	dasCap := supportsDasDad(d)                          // dasCap: hasCapability(0x100000) — the DAS/DAD device gate (int 1500-1539)
	mcastInspectCap := hasCap(d.Extra, "fw3_caps", 0x80) // MulticastInspect = fw3_caps bit 7
	for n, v := range vaps {                             // 0-based over emissions → row index n+1
		ngBand := radios[v.RadioN-1].Band == "ng"
		rd.emitAaaRows(b, n+1, v, openHostapd, dasCap)
		rd.emitWirelessRows(b, n+1, v, bgaFilterCap, mcastInspectCap, ngBand)
	}

	// VLAN wiring (doc §6): tag table, bridges, netconf, dhcpc — each with
	// its own counter.
	rd.emitVlanBlocks(b, d, vaps)
}

func boolStr(v bool) string {
	if v {
		return "enabled"
	}
	return "disabled"
}

// hasCap reports whether the record's caps word carries the mask
// (Device.hasCapability javap: `(caps & mask) == mask`, X.getInt default 0
// when the field is absent — an unreported word means every capability is
// unsupported, FID-15). The caps words are device-refreshable inform
// fields (store deviceRefreshableKeys): the row gates below are
// record-driven, never model literals.
func hasCap(extra store.JSONMap, key string, mask int64) bool {
	known, v := wireless.NumFromExtra(extra, key)
	return known && v&mask == mask
}

// intentOr returns the admin intent value when set, else the device's
// radio_table echo (CONTEXT.md: admin-owned rows win, device-refreshable
// caps stay verbatim where no intent exists).
func intentOr(intent, echo string) string {
	if intent != "" {
		return intent
	}
	return echo
}

// antennaGain: builtin_antenna → builtin_ant_gain (default 0), else
// antenna_gain (default 6 when absent, doc §3).
func antennaGain(raw map[string]any) string {
	if wireless.JSONBool(raw, "builtin_antenna") {
		return wireless.JSONStr(raw, "builtin_ant_gain", "0")
	}
	return wireless.JSONStr(raw, "antenna_gain", "6")
}

// emitAaaRows writes the aaa.<n> block for one vap per doc §4:
// always-first block, then the security branch (§4.2 open, §4.3 WPA),
// then the common tail.
func (rd *render) emitAaaRows(b *strings.Builder, n int, v wireless.VapPlan, openHostapd, dasCap bool) {
	p := fmt.Sprintf("aaa.%d.", n)
	prefix := rd.lineWriter(b, "aaa-rows")
	line := func(k, vv string) { prefix(p+k, vv) }
	name := wireless.SSIDOf(v.Wlan)

	// WPA3 family (admin securities wpa3-p / wpa2-wpa3 → jar flags
	// wpa3_support / wpa3_transition): the UI-shaped stored fields are
	// implied by the security enum in v1 — no separate admin knobs. The
	// stored pmf_mode is required (wpa3-p) / optional (wpa2-wpa3), and the
	// vap walker forces wpa_mode="wpa2" onto every WPA3-flagged vap
	// (B/F.Ó00000, tmpwork/javap/com__ubnt__service__config__B__F.txt
	// 665-680) — both surface as byte differences below.
	wpa3 := v.Wlan.Security == "wpa3-p" || v.Wlan.Security == "wpa2-wpa3"
	transition := v.Wlan.Security == "wpa2-wpa3"

	// §4.1 always-first block (int §566-578; no log_level row: record field
	// absent ⇒ default never >= 0). pmf rows come from the stored pmf_mode
	// (PmfMode.of: status=enabled iff mode != DISABLED, row value=intValue;
	// WDS forces DISABLED — no WDS vaps here): WPA3 modes imply
	// required(2)/optional(1), every other security keeps DISABLED(0).
	pmfStatus, pmfMode := "disabled", "0"
	if wpa3 {
		pmfStatus = "enabled"
		if transition {
			pmfMode = "1" // PmfMode OPTIONAL ("optional", 1)
		} else {
			pmfMode = "2" // PmfMode REQUIRED ("required", 2)
		}
	}
	line("pmf.status", pmfStatus)
	line("pmf.mode", pmfMode)
	line("ft.status", "disabled")
	line("country_beacon", "disabled")
	line("11k.status", "disabled")

	br := aaaBridge(v)
	line("br.devname", br)
	line("devname", "ath"+strconv.Itoa(v.AthN))
	line("driver", "madwifi") // atheros bean naming branch (doc §0)
	line("ssid", name)

	switch v.Wlan.Security {
	case "open":
		// §4.2: status = enabled iff supportOpenHostapd (wifi_caps 0x2000,
		// Device.hasWifiCapability — absence of the reported field means
		// DISABLED, not enabled: X.getInt default 0, FID-15).
		if openHostapd {
			line("status", "enabled")
		} else {
			line("status", "disabled")
		}
		line("id", v.ID)
		// no wpa.* rows in the open branch (§4.2).
	default:
		if v.Wlan.Security == "wpa-eap" && !wlanHasRadiusProfile(v.Wlan) {
			// The jar's requireRadiusProfile() invalid-profile path still
			// emits the vap (int §13492+ warn shape): a WPA-EAP vap with
			// no resolvable RADIUS servers is DEAD on the device. The
			// admin API now enforces a profile (adminapi.validateWlanEap),
			// so this fires only for envelopes built outside it.
			rd.alerts = append(rd.alerts, Alert{
				Msg: "provisioning WPA-EAP wlan without RADIUS servers; " +
					"emitting mgmt=WPA-EAP with auth_cache enabled, no radius.* rows",
			})
		} else if v.Wlan.Security == "wpa-eap" && v.Wlan.RadiusSecret == "" {
			// Sibling out-of-API guard: usable servers are configured (auth
			// rows emit below) but the profile-level secret is empty, so
			// every row would carry `secret=` with an empty value — a vap
			// that cannot authenticate against RADIUS. validateWlanEap
			// rejects this shape at the admin API; the alert covers
			// envelopes built outside it, exactly like the profile-less
			// case above.
			rd.alerts = append(rd.alerts, Alert{
				Msg: "provisioning WPA-EAP wlan without a radius secret; " +
					"emitting radius.auth rows with an empty secret= value",
			})
		}
		line("status", "enabled") // only is_wds_uplink → disabled; we have none

		// NOTE for wpa-eap: still the fixed §4.3 block; psk uses the same
		// getWpaPreSharedKey() fallback shape.
		line("verbose", "2")
		// wpa_mode: AUTO → 3 when absent (the plain securities; FID-4 —
		// NOT wpa2's 2). The WPA3 modes flip it: the vap walker forces
		// wpa_mode="wpa2" onto every WPA3-flagged vap on a WPA3-capable
		// chipset before the writer runs (B/F.Ó00000 — duplicate + put,
		// B__F.txt 665-680, reached via class()/super() on both the
		// capable and the downgrade paths), so WpaMode.WPA2.getMode()=2
		// for wpa3-p and wpa2-wpa3 alike.
		if wpa3 {
			line("wpa", "2")
		} else {
			line("wpa", "3")
		}
		line("eapol_version", "2")
		line("wpa.group_rekey", "3600")
		line("p2p", "disabled")
		line("p2p_cross_connect", "disabled")
		line("proxy_arp", "disabled")
		line("is_guest", "false")
		line("tdls_prohibit", "disabled")
		line("bss_transition", "enabled")
		line("id", v.ID)

		psk := v.Wlan.Passphrase
		if psk == "" {
			psk = fallbackPsk // getWpaPreSharedKey() fallback shape (§8)
		}

		if wpa3 {
			// int 2761-2828: both rows ride the isWpa3() gate;
			// wpa3.transition always carries its enabled|disabled value.
			line("wpa3.support", "enabled")
			if transition {
				line("wpa3.transition", "enabled")
			} else {
				line("wpa3.transition", "disabled")
			}
			// SAE sub-writer B/O0OO.Ó00000 runs at the HEAD of the mgmt
			// writer (int ~8589), so its rows sit between
			// wpa3.transition and wpa.key.1.mgmt. Row 1:
			// wpa3.ft.status — isWpa3SaeFastRoamingEnabled() default
			// false (WlanConf.txt:2031). sae.anti_clogging / sae.sync
			// need a stored int > 0 and sae.groups.* a non-empty list;
			// v1 sets none, so the rows are absent — the jar's own
			// unset-field shape.
			line("wpa3.ft.status", "disabled")
			// PsK sub-writer (B/O0OO o00000 + com.ubnt.service.wifi.class
			// o00000): no sae_psk entries ⇒ the resolver returns "" and
			// the psk falls back to getWpaPreSharedKey() — the SAME
			// value the wpa.psk row below carries. Transition emits the
			// WPA2-side psk row here; its DUPLICATE of the mgmt writer's
			// own wpa.psk row is the jar's byte shape. Wpa3-only emits
			// the broadcast sae.psk.1 pair instead (mac literal
			// ff:ff:ff:ff:ff:ff, slots 1-based).
			if transition {
				line("wpa.psk", psk)
			} else {
				line("sae.psk.1.psk", psk)
				line("sae.psk.1.mac", "ff:ff:ff:ff:ff:ff")
			}
		}
		// Row order below the fixed block per the AAA writer (int offsets
		// 2357-3031 + EAP sub-writer at 8616-8920): [wpa3.*/sae.* rows]
		// → mgmt → psk → auth_cache → [radius.*] → dynamic_vlan →
		// wpa.1.pairwise → pmf.cipher (FID-25).
		mgmt := "WPA-PSK"
		if v.Wlan.Security == "wpa-eap" {
			mgmt = "WPA-EAP"
		}
		if wpa3 {
			mgmt = "SAE" // mgmt writer: isWpa3() overrides the PSK/EAP value
		}
		line("wpa.key.1.mgmt", mgmt)
		line("wpa.psk", psk) // psk writer: NEVER hashed/obfuscated (§8)
		if v.Wlan.Security == "wpa-eap" {
			// always "enabled" at WlanConf's auth_cache is(..., true) default
			line("auth_cache", "enabled")
			// radius.auth.<i>.* rows (int §791-840): the inline RADIUS
			// profile's auth servers, copied onto the wlanConf by the
			// controller (copyAttrsIfPresent, int §1401-1405). Row index =
			// ARRAY POSITION in radius_servers (slots 1..4): the jar never
			// backfills an empty-IP slot and never emits a 5th server.
			// The admin API rejects empty IPs and >4 entries, so both
			// guards below are renderer defense mirroring the jar shape.
			// Port 0 is the jar default 1812; the secret is the
			// profile-level x_secret value, verbatim on every server row.
			for idx, srv := range v.Wlan.RadiusServers {
				if idx >= maxRadiusAuthSlots {
					break
				}
				if srv.IP == "" {
					continue // jar shape: empty ip ⇒ no rows for the slot
				}
				rp := fmt.Sprintf("radius.auth.%d.", idx+1)
				line(rp+"ip", srv.IP)
				if srv.Port == 0 {
					line(rp+"port", "1812")
				} else {
					line(rp+"port", strconv.Itoa(srv.Port))
				}
				line(rp+"secret", v.Wlan.RadiusSecret)
			}
			// radius.acct.<i>.* rows (§12 row 1013, doc §4.3 line 416):
			// the inline profile's accounting servers, emitted ONLY when
			// accounting_enabled — with accounting off the render is
			// byte-identical to a WLAN with no accounting fields at all
			// (pinned by the renderer goldens). Slot semantics mirror the
			// auth writer: row index = ARRAY POSITION (slots 1..4, empty-IP
			// slot skipped with NO backfill, a 5th server has no slot) and
			// port 0 renders as the jar's 1813 default; the admin API
			// rejects empty IPs and >4 entries, so the guards are renderer
			// defense, exactly like the auth loop above. The secret is the
			// profile-level RadiusSecret on every row (the doc's
			// `<x_secret>` symbol is the same profile-level secret the auth
			// rows use).
			if v.Wlan.AccountingEnabled {
				// radius.das.*/radius.dad.* rows (int offsets 176-299, 527-736):
				// gated on accounting_enabled && hasCapability(0x100000) &&
				// radius_das_enabled (the jar also ORs hotspot2conf_enabled —
				// unmodeled in our inline profile). The dad block (dad.status,
				// dad.port=3799) emits once per DEVICE RENDER (rd.dasDadStatusDone =
				// jar local 19); the das block re-emits dad.status alongside
				// das.status/das.port on EVERY emitted index — the duplicate is the
				// jar's own byte shape. das.port = 3800 + the aaa index. Client rows
				// ride the acct-server loop below: the <ip> is the server bean's own
				// ip field (X.getString(srv,"ip",""), offsets 570-580/670-692) —
				// admin-configured data, the reason §12 row 1014 flips implemented.
				dasGate := v.Wlan.RadiusDASEnabled && dasCap
				if dasGate {
					if !rd.dasDadStatusDone {
						line("radius.dad.status", "enabled")
						line("radius.dad.port", "3799")
						rd.dasDadStatusDone = true
					}
					line("radius.das.status", "enabled")
					line("radius.das.port", strconv.Itoa(3800+n))
					line("radius.dad.status", "enabled")
				}
				// dasClientDone is the jar's once-per-aaa-index das.client flag
				// (jar local 8, int offsets 302-303): reset per emitAaaRows call,
				// advancing only when the das.client/das.secret pair emits (the
				// first non-empty-IP acct server of this index).
				dasClientDone := false
				for idx, srv := range v.Wlan.AcctServers {
					if idx >= maxRadiusAuthSlots {
						break
					}
					if srv.IP == "" {
						continue // same jar shape as the auth slots
					}
					rp := fmt.Sprintf("radius.acct.%d.", idx+1)
					line(rp+"ip", srv.IP)
					if srv.Port == 0 {
						line(rp+"port", "1813")
					} else {
						line(rp+"port", strconv.Itoa(srv.Port))
					}
					line(rp+"secret", v.Wlan.RadiusSecret)
					if dasGate {
						if !dasClientDone {
							line("radius.das.client", srv.IP)
							line("radius.das.secret", v.Wlan.RadiusSecret)
							dasClientDone = true
						}
						line(fmt.Sprintf("radius.dad.client.%d.cidr", idx+1), srv.IP+"/32")
						line(fmt.Sprintf("radius.dad.client.%d.secret", idx+1), v.Wlan.RadiusSecret)
					}
				}
			}
			// interim_update.* rows (§12 row 1014, doc §4.3 line 420):
			// gated on interim_update_enabled AND accounting_enabled (the
			// jar's own gates make them unreachable without accounting
			// anyway — §12 row 1014 rationale). Row values are the jar's
			// literals: status=enabled, interval=3600 (the doc's `<3600>`
			// default; the inline profile carries no interval knob).
			if v.Wlan.AccountingEnabled && v.Wlan.InterimUpdateEnabled {
				line("interim_update.status", "enabled")
				line("interim_update.interval", "3600")
			}
			// dynamic_vlan (int §613-624; vlan_wlan_mode knob): ""/disabled
			// → 0, optional → 1, required → 2.
			line("dynamic_vlan", dynamicVlanOf(v.Wlan.RadiusVLANMode))
		}
		// wpa_enc AUTO → CCMP; getRsnGroup(mode, !isWpa3) stays "CCMP" for
		// the WPA3 modes too (the TKIP CCMP branch needs wpa_mode==WPA1,
		// int 2924-2982; §8).
		line("wpa.1.pairwise", "CCMP")
		line("pmf.cipher", "AES-128-CMAC")
	}

	// §4.3/§613-624 common tail (macacl off, not hidden).
	line("radius.macacl.status", "disabled")
	line("hide_ssid", "false")
}

// maxRadiusAuthSlots is the system_cfg writer's fixed auth row count
// (radius.auth.1..4, int §791-840); a 5th server has no slot to land in.
const maxRadiusAuthSlots = 4

// dynamicVlanOf maps the admin API's vlan_wlan_mode knob to the
// dynamic_vlan row (int §613-624): ""/disabled → 0, optional → 1,
// required → 2. Unknown values collapse to the conservative 0 — the admin
// API rejects anything but the four accepted spellings, so the default is
// renderer defense.
func dynamicVlanOf(mode string) string {
	switch mode {
	case "optional":
		return "1"
	case "required":
		return "2"
	default:
		return "0"
	}
}

// wlanHasRadiusProfile reports whether the inline RADIUS profile yields at
// least one emitted auth row — the emission-side equivalent of the jar's
// requireRadiusProfile() gate: an EAP vap with zero resolvable servers is
// dead on the device and is flagged with an Alert instead.
func wlanHasRadiusProfile(w wireless.Wlan) bool {
	for idx, srv := range w.RadiusServers {
		if idx >= maxRadiusAuthSlots {
			break
		}
		if srv.IP != "" {
			return true
		}
	}
	return false
}

// aaaBridge resolves the bridge hosting this vap's athdev (doc §6/§555-561).
func aaaBridge(v wireless.VapPlan) string {
	if v.Vid == 0 {
		return "br0"
	}
	return "br0." + strconv.Itoa(v.Vid)
}

// emitWirelessRows writes the wireless.<n> block per doc §5 (worked-example
// key order; security is LITERAL none, authmode 0 only for open).
func (rd *render) emitWirelessRows(b *strings.Builder, n int, v wireless.VapPlan, bgaFilterCap, mcastInspectCap, ngBand bool) {
	p := fmt.Sprintf("wireless.%d.", n)
	prefix := rd.lineWriter(b, "wireless-rows")
	line := func(k, vv string) { prefix(p+k, vv) }

	line("mode", "master")
	line("devname", "ath"+strconv.Itoa(v.AthN))
	line("id", v.ID)
	line("status", "enabled") // literal — disabled wlans never reach here
	if v.Wlan.Security == "open" {
		line("authmode", "0")
	} else {
		line("authmode", "1")
	}
	// l2_isolation = enabled iff (this wlan's l2_isolation flag || is_guest)
	// (int offsets 3468-3502); both false in our admin API, and FID-51 notes
	// the polarity stays ambiguous until those fields exist — the defaultValue
	// is "disabled" either way (is_guest=false ⇒ same).
	line("l2_isolation", "disabled")
	line("is_guest", "false")
	line("security", "none") // ⚠ literal, even for WPA (doc §5 line 250)
	line("addmtikie", "disabled")
	line("ssid", wireless.SSIDOf(v.Wlan))
	line("hide_ssid", "false")
	line("mac_acl.status", "enabled") // literal
	line("mac_acl.policy", "deny")    // literal
	line("wmm", "enabled")
	line("uapsd", "disabled")
	line("parent", v.Phyname) // radio TABLE device name (§1399)
	line("puren", "0")
	line("pureg", "1") // b_supported default false ⇒ jour pure-g (§8)
	line("usage", "user")
	line("wds", "disabled")
	line("mcast.enhance", "0")
	// multicast.inspect: written for EVERY vap, value from the device's
	// fw3_caps bit 7 capability (MulticastInspect — rust-apctl
	// wlan.rs:876); emission itself is unconditional, unlike bga_filter
	// below. A raw-bool row: `true`/`false`, never enabled/disabled —
	// rust-apctl passes the bare capability bit (no `on_off` wrapper,
	// which its wds/uapsd/no2ghz_oui rows use), and go-unifi's U7LT
	// profile render (render.go:481) spells the row `false`. The vendored
	// capture carries no network-class values (deltas.json counts only),
	// so these two renderers, not the capture, are the value authority.
	line("multicast.inspect", strconv.FormatBool(mcastInspectCap))
	line("autowds", "disabled")
	line("vport", "disabled")
	line("vwire", "disabled")
	line("schedule_enabled", "disabled")
	line("no2ghz_oui", "disabled")
	// condition-gated follow-ups that always fire at defaults (§7 example):
	line("element_adopt", "disabled")
	line("mcastrate", "auto")
	// bga_filter: emitted only when the device reports wifi_caps bit 64
	// (hasWifiCapability(64), int offsets 4433-4546); absent capability →
	// the ROW IS SKIPPED entirely, not "disabled" (FID-51). At our defaults
	// (no wds vaps; forward_bpdu absent ⇒ bga bridge-flooded ON) the value
	// is enabled. forward_bpdu tie-in unrepresentable in the admin API — flagged.
	if bgaFilterCap {
		line("bga_filter", "enabled")
	}
	line("dtim_period", "3")
	// ng minimum-rate rows. The jar makes these conditional
	// (docs/PROTOCOL-systemcfg-wireless.md §5 follow-ups:
	// minrate_<band>_enabled off → skipped) — but the official
	// controller's WLAN docs carry the 2.4 GHz rate control ON by default
	// (1000 kbps, CCK rates allowed), so every official push at this
	// firmware line emits them. Placement (ng vap only) and values:
	// go-unifi's U7LT profile vap.json — in the upstream directory that
	// holds the byte-identical base.cfg/classes.txt/deltas.json vendored
	// here — lists exactly these four keys under 2g.wireless and none
	// under 5g.wireless, with minrate_cck_rates.status=true; rust-apctl
	// wlan.rs:827-833, 912-932 agrees. The vendored deltas.json total
	// (wireless:66) is merely CONSISTENT with that placement — a per-section
	// total cannot localize rows to a vap. minrate_cck_rates.status is a
	// raw-bool row (`true`), unlike the `.status` rows spelled
	// enabled/disabled above.
	// No rate knobs are modeled here, so the product-default shape is the
	// only one rendered; when per-WLAN rate knobs are modeled these become
	// intent-driven and a disabled rate control must SKIP the rows, not
	// zero them (recorded follow-up, docs/PROTOCOL-systemcfg-system.md).
	if ngBand {
		line("minrate_data", "1000")
		line("beacon_rate", "1000")
		line("mgmt_rate", "1000")
		line("minrate_cck_rates.status", "true")
	}
}

// emitVlanBlocks writes `# vlan`, `# bridge`, `# netconf` and `# dhcpc`
// from the vap wiring (doc §6 + §7 excerpt).
//
// Merge model (FID-2, int/String bytecode): a vlan-table row keyed
// ("vlan", <vid>) accumulates a PORT SET from both wlan sides — the
// per-vap ath members (`br0.<vid>` ath ports, int offsets 2733-2830) AND
// the eth-port×vid sub-interfaces `<eth>.<vid>` (int offsets 3662-3730,
// ports×vids) — and the bridge writer (String offsets 3886-4052) drains
// each row as `bridge.<j>.port.<k>.devname`. The `# vlan` block itself
// prints eth-ports×vids pairs (String offsets ~3862-3970: vids outer,
// ports inner). Status rows: vlan.status/bridge.status exist even when
// their table is empty (disabled), netconf.status/dhcpc.status are
// written unconditionally (FID-14).
// The netconf section itself is emitted by emitNetconfSection (see its
// doc for the mgmt-instance + validator rationale).
func (rd *render) emitVlanBlocks(b *strings.Builder, d store.Device, vaps []wireless.VapPlan) {
	line := rd.lineWriter(b, "vlan-blocks")

	// Eth inventory comes from ethernet_table, then if_table, then the learned
	// uplink. port_table is deliberately NOT used: its
	// names are labels ("Main", "Secondary"), not ifaces, and the same record
	// reports has_eth1=false with a lone eth0 in if_table. An absent/partial
	// inventory is flagged: we then fall back to a single inferred uplink
	// instead of inventing ports (partial-eth-inventory flag, FID-2).
	ethIfaces, ethKnown := ethPortNames(d)
	if !ethKnown {
		rd.alerts = append(rd.alerts, Alert{
			Msg: "wireless provision: no ethernet_table/if_table inventory in the device record; " +
				"falling back to a single inferred uplink (partial eth inventory)",
		})
	}

	// collect tagged vids (sorted) and bridge memberships
	vidAths := map[int][]string{}
	var vids []int
	for _, v := range vaps {
		if v.Vid != 0 {
			if _, seen := vidAths[v.Vid]; !seen {
				vids = append(vids, v.Vid)
			}
			vidAths[v.Vid] = append(vidAths[v.Vid], "ath"+strconv.Itoa(v.AthN))
		}
	}
	sort.Ints(vids)

	// `# vlan`: status row exists always; rows are eth-port×vid pairs.
	b.WriteString("# vlan\n")
	if len(vids) > 0 {
		line("vlan.status", "enabled")
		i := 0
		for _, vid := range vids {
			for _, p := range ethIfaces {
				i++
				line(fmt.Sprintf("vlan.%d.devname", i), p)
				line(fmt.Sprintf("vlan.%d.id", i), strconv.Itoa(vid))
			}
		}
	} else {
		line("vlan.status", "disabled")
	}

	// bridge section: status row first, then mgmt br0 (infra eth ports +
	// untagged aths), then one br0.<vid> per sorted vid carrying BOTH the
	// `<eth>.<vid>` sub-interface ports and the vap ath ports (FID-2).
	b.WriteString("# bridge\n")
	line("bridge.status", "enabled")
	j := 0
	writeBridge := func(name string, ports ...string) {
		j++
		line(fmt.Sprintf("bridge.%d.devname", j), name)
		line(fmt.Sprintf("bridge.%d.fd", j), "1")
		line(fmt.Sprintf("bridge.%d.stp.status", j), "disabled")
		for k, port := range ports {
			line(fmt.Sprintf("bridge.%d.port.%d.devname", j, k+1), port)
		}
	}
	untagged := append([]string{}, ethIfaces...)
	for _, v := range vaps {
		if v.Vid == 0 {
			untagged = append(untagged, "ath"+strconv.Itoa(v.AthN))
		}
	}
	writeBridge("br0", untagged...)
	for _, vid := range vids {
		tagged := make([]string, 0, len(ethIfaces)+len(vidAths[vid]))
		for _, p := range ethIfaces {
			tagged = append(tagged, p+"."+strconv.Itoa(vid))
		}
		tagged = append(tagged, vidAths[vid]...)
		writeBridge("br0."+strconv.Itoa(vid), tagged...)
	}

	// netconf: always the management instance (netconf.1) first, then the
	// tagged instances numbered contiguously from 2. See emitNetconfSection.
	rd.emitNetconfSection(b, d, vids)

	// dhcpc: status row always; then the mgmt dhcp-client row for the
	// mgmt dev — the classic writer emits dhcpc.<n>.status + .devname
	// whenever config_network.type != "static" (B__P javap offsets
	// 38-115; the site default type is "dhcp", so this is the default
	// shape), FID-13. The guest-vlan branch (.ip_only=true) needs an
	// is_guest flag the admin API does not have yet. (FID-14)
	b.WriteString("# dhcpc\n")
	line("dhcpc.status", "enabled")
	line("dhcpc.1.status", "enabled")
	line("dhcpc.1.devname", mgmtDevOf(d))
}

// factoryMgmtIP and factoryMgmtNetmask preserve the device's factory
// baseline. Runtime addressing is owned by udhcpc; the emitted dhcpc.1=br0
// section stays unchanged, so these fallback static rows do not affect an
// adopted device.
const (
	factoryMgmtIP      = "192.168.1.20"
	factoryMgmtNetmask = "255.255.255.0"
)

// emitNetconfSection echoes the factory network inventory before appending
// tagged bridge instances. system_cfg is a full replacement, and changing
// netconf can restart the network plugin and drop management connectivity;
// preserve the baseline rows until a device-validated alternative exists.
//
// Numbering follows the factory inventory: netconf.1 is the management
// bridge, followed by ethernet ports, radio slots, then tagged bridges.
// The management row intentionally keeps the factory static address even
// when the real builder would emit DHCP values. Ethernet and radio rows also
// preserve the factory shape; active VAPs are raised by the wireless plugin.
// netconf.1.status is required by the firmware validator, along with
// users.1.status and sshd.status (docs/AP-FIRMWARE-APPLY-PATH.md §3).
// mgmt_dev may override the management interface name via mgmtDevOf.
func (rd *render) emitNetconfSection(b *strings.Builder, d store.Device, vids []int) {
	line := rd.lineWriter(b, "netconf")

	b.WriteString("# netconf\n")
	line("netconf.status", "enabled")

	n := 0
	next := func() string {
		n++
		return fmt.Sprintf("netconf.%d.", n)
	}

	// netconf.1: management instance (factory echo, factory row order).
	m := next()
	line(m+"autoip.status", "disabled")
	line(m+"devname", mgmtDevOf(d))
	line(m+"ip", factoryMgmtIP)
	line(m+"netmask", factoryMgmtNetmask)
	line(m+"status", "enabled")
	line(m+"up", "enabled")

	// eth port instances (factory echo; ethPortNames falls back to the
	// inferred uplink, never invents ports).
	ports, _ := ethPortNames(d)
	for _, p := range ports {
		m := next()
		line(m+"autoip.status", "disabled")
		line(m+"devname", p)
		line(m+"ip", "0.0.0.0")
		line(m+"promisc", "enabled")
		line(m+"status", "enabled")
		line(m+"up", "enabled")
	}

	// radio slot instances ath0..ath<n> (factory echo).
	for i := range wireless.StoredRadios(d) {
		m := next()
		line(m+"autoip.status", "disabled")
		line(m+"devname", "ath"+strconv.Itoa(i))
		line(m+"ip", "0.0.0.0")
		line(m+"promisc", "enabled")
		line(m+"status", "enabled")
		line(m+"up", "disabled")
	}

	// tagged-vid bridge instances (additive; real-builder shape).
	for _, vid := range vids {
		m := next()
		line(m+"status", "enabled")
		line(m+"devname", "br0."+strconv.Itoa(vid))
		line(m+"ip", "0.0.0.0")
		line(m+"autoip.status", "disabled")
		line(m+"promisc", "enabled")
		line(m+"up", "enabled")
	}
}

// maxEthPorts bounds the port inventory taken from either device-reported
// table.
const maxEthPorts = 64

// ethPortNames derives the physical eth port names from the record's inform
// passthrough: sum of ethernet_table num_port values (per the vlan writer's
// port count), entries without num_port count as one each. When ethernet_table
// is absent, ethN names in if_table are used, else the learned uplink. Returns
// known=false when no usable inventory is present (the caller flags partial
// inventory, FID-2).
func ethPortNames(d store.Device) (ports []string, known bool) {
	if names, ok := ethPortNamesFromEthernetTable(d); ok {
		return names, true
	}
	if names, ok := ethPortNamesFromIfTable(d); ok {
		return names, true
	}
	if up, ok := d.Extra["uplink"].(string); ok && isEthIfaceName(up) {
		return []string{up}, false
	}
	return []string{defaultEthIface}, false
}

// ethPortNamesFromEthernetTable expands ethernet_table entries into ethN names
// (an entry without num_port counts as one port). Both counts are clamped:
// num_port is device-reported, so it must not drive an unbounded allocation.
// Per entry, n is capped at 8 (real APs carry 1-2 ports); the aggregate total
// is capped at maxEthPorts.
func ethPortNamesFromEthernetTable(d store.Device) ([]string, bool) {
	rawList, ok := d.Extra["ethernet_table"].([]any)
	if !ok {
		return nil, false
	}
	const maxPerEntry = 8
	total := 0
	sawEntries := false
	for _, item := range rawList {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		sawEntries = true
		if n := wireless.JSONInt(m, "num_port"); n > 0 {
			if n > maxPerEntry {
				n = maxPerEntry
			}
			total += n
		} else {
			total++
		}
	}
	if !sawEntries || total <= 0 {
		return nil, false
	}
	if total > maxEthPorts {
		total = maxEthPorts
	}
	out := make([]string, 0, total)
	for i := 0; i < total; i++ {
		out = append(out, "eth"+strconv.Itoa(i))
	}
	return out, true
}

// ethPortNamesFromIfTable collects the distinct ethN interface names the
// device reports in if_table (its interface inventory). This is the fallback
// the 6.8.2 U7PG2 needs when it omits ethernet_table. port_table is
// deliberately not consulted — its entries are labels ("Main", "Secondary"),
// not ifaces — and the same record reports has_eth1=false, so deriving a port
// count from it would invent an eth1 the device does not have.
func ethPortNamesFromIfTable(d store.Device) ([]string, bool) {
	rawList, ok := d.Extra["if_table"].([]any)
	if !ok {
		return nil, false
	}
	seen := map[string]bool{}
	for _, item := range rawList {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		name, _ := m["name"].(string)
		if !isEthIfaceName(name) {
			continue
		}
		seen[name] = true
	}
	if len(seen) == 0 {
		return nil, false
	}
	out := make([]string, 0, len(seen))
	for name := range seen {
		out = append(out, name)
	}
	sort.Strings(out)
	if len(out) > maxEthPorts {
		out = out[:maxEthPorts]
	}
	return out, true
}

// isEthIfaceName reports whether name is of the form "ethN" (N ≥ 0 digits).
func isEthIfaceName(name string) bool {
	if !strings.HasPrefix(name, "eth") || len(name) == len("eth") {
		return false
	}
	for _, r := range name[len("eth"):] {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}
