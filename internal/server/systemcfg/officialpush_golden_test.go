package systemcfg

// officialpush_golden_test.go — goldens against the vendored official-push
// reference (docs/evidence/U7LT-6.8.2.15592): the model-class rows the
// official 6.8.x controller pushes (byte-verified against base.cfg, the
// classified subtraction of one real push to a UAP-AC-Lite at this exact
// firmware line), and the per-section added-row counts one both-band
// network contributes on a site that already has one on the same VLAN
// (deltas.json, observed on the capture's controller). The renderer's
// full-document assembly order is NOT asserted here — it is the
// live-proven one and deviates from the official document order by
// record (docs/PROTOCOL-systemcfg-system.md §residuals); what these
// goldens pin is the row SET and each section's internal order.

import (
	"encoding/json"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/lucavb/open-unifi/internal/store"
	"github.com/lucavb/open-unifi/internal/wireless"
)

// evidenceDir is the vendored official-push reference, relative to this
// package's directory. The files are committed with blob-SHA provenance
// (see the directory's README); a missing file means the checkout is
// broken, not that the test should skip.
const evidenceDir = "../../../docs/evidence/U7LT-6.8.2.15592"

// officialPushRecord is a U7LT-shaped record for the official-push
// goldens: radio names and antenna gain match the captured U7LT
// (wifi0/wifi1, gain 3 — base.cfg radio.1/2), one eth port, the bench
// record's builtin-antenna echo shape, and the caps words borrowed from the bench U7PG2's 6.8.2.15592
// record (the zz harness mirrors that live inform; no U7LT caps capture
// exists — a documented fixture borrow,
// docs/PROTOCOL-systemcfg-system.md). The borrowed words carry every
// gate these rows need: fw_caps bit 4 (switch), wifi_caps bit 19 (mark),
// wifi_caps2 bit 4 (acsdfs), wifi_caps bit 6 (bga_filter).
func officialPushRecord() store.Device {
	return store.Device{
		MAC: "aabbccddeeff", Model: "U7LT", State: store.StateAdopted,
		CfgVersion: "aaaa", AppliedCfg: "aaaa",
		Extra: store.JSONMap{
			"fw_caps": 3892247871.0, "fw2_caps": 1208549376.0,
			"wifi_caps": 559857373.0, "wifi_caps2": 48.0,
			"radio_table": []any{
				map[string]any{"name": "wifi0", "radio": "ng", "channel": "0",
					"tx_power_mode": "auto", "tx_power": "auto",
					"builtin_antenna": true, "builtin_ant_gain": 3.0},
				map[string]any{"name": "wifi1", "radio": "na", "channel": "0",
					"tx_power_mode": "auto", "tx_power": "auto",
					"builtin_antenna": true, "builtin_ant_gain": 3.0},
			},
			// if_table mirrors the bench 6.8.2 inform shape (no
			// ethernet_table). The num_port value is deliberately the
			// device-reported 2: ethPortNamesFromIfTable ignores it and
			// counts distinct ethN names — the documented resolver for
			// this firmware line — so this record renders one switch
			// port, matching the captured 1-port U7LT.
			"if_table": []any{
				map[string]any{"name": "eth0", "num_port": 2.0},
			},
		},
	}
}

// capsLessTier1Record is officialPushRecord stripped of every capability
// word: no gate bit is set, so each gate can be switched on by exactly one
// word below.
func capsLessTier1Record() store.Device {
	rec := officialPushRecord()
	for _, k := range []string{"wifi_caps", "wifi_caps2", "fw_caps", "fw3_caps"} {
		delete(rec.Extra, k)
	}
	return rec
}

// TestOfficialPushCapGatesBitExact pins each official-push gate to its
// word AND its bit: a record carrying only the gate bit renders the
// rows; the neighboring bit, or the same bit on the wrong word, renders
// nothing. TestRenderGolden pins the all-absent baseline. Bits are int64
// masks (the word's natural type, wireless.NumFromExtra) and reach the
// record as the float64 an inform decoder would leave.
func TestOfficialPushCapGatesBitExact(t *testing.T) {
	env := SiteFacts{WLANs: []wireless.Wlan{officialPushEnvelope("corp", "5629b670e3f80a139930d113")}}
	cases := []struct {
		name    string
		word    string
		bit     int64
		present []string
	}{
		{"mark: wifi_caps bit 19", "wifi_caps", 0x80000,
			[]string{"# mark\n", "mark.1.name=guest\n"}},
		{"switch: fw_caps bit 4", "fw_caps", 0x10,
			[]string{"# switch\n", "switch.port.1.name=Port 1\n"}},
		{"acsdfs: wifi_caps2 bit 4", "wifi_caps2", 0x10,
			[]string{"radio.2.acsdfs=disabled\n"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			render := func(word string, bit int64) string {
				rec := capsLessTier1Record()
				if word != "" {
					rec.Extra[word] = float64(bit)
				}
				res, err := Render(rec, env)
				if err != nil {
					t.Fatal(err)
				}
				return res.Text
			}
			for _, want := range tc.present {
				if got := render(tc.word, tc.bit); !strings.Contains(got, want) {
					t.Fatalf("%s=%#x must render %q:\n%s", tc.word, tc.bit, want, got)
				}
			}
			// The rows are grouped so one absence token per family covers
			// every row the gate emits.
			absent := map[string]string{
				"wifi_caps": "# mark\n", "wifi_caps2": "acsdfs=", "fw_caps": "switch.",
			}[tc.word]
			for _, wrong := range []struct {
				label string
				word  string
				bit   int64
			}{
				{"neighboring bit", tc.word, tc.bit << 1},
				{"gate bit on the wrong word", map[string]string{"wifi_caps": "fw_caps", "wifi_caps2": "wifi_caps", "fw_caps": "wifi_caps"}[tc.word], tc.bit},
				{"no caps words at all", "", 0},
			} {
				if got := render(wrong.word, wrong.bit); strings.Contains(got, absent) {
					t.Fatalf("%s (%s=%#x) must not render the gated rows, found %q:\n%s", wrong.label, wrong.word, wrong.bit, absent, got)
				}
			}
		})
	}
}

// TestOfficialPushMulticastInspectBitExact — multicast.inspect is written
// on every vap and its VALUE is the fw3_caps bit 7 capability, spelled as
// a raw bool: `true` only when the bit is set; the neighboring bit, the
// same bit on another word, or no fw3_caps at all all render `false`.
func TestOfficialPushMulticastInspectBitExact(t *testing.T) {
	env := SiteFacts{WLANs: []wireless.Wlan{officialPushEnvelope("corp", "5629b670e3f80a139930d113")}}
	render := func(word string, bit int64) string {
		rec := capsLessTier1Record()
		if word != "" {
			rec.Extra[word] = float64(bit)
		}
		res, err := Render(rec, env)
		if err != nil {
			t.Fatal(err)
		}
		return res.Text
	}
	for _, vap := range []string{"wireless.1.", "wireless.2."} {
		if got := render("fw3_caps", 0x80); !strings.Contains(got, vap+"multicast.inspect=true\n") {
			t.Fatalf("fw3_caps bit 7 must render %smulticast.inspect=true:\n%s", vap, got)
		}
		for _, wrong := range []struct {
			label string
			word  string
			bit   int64
		}{
			{"neighboring bit", "fw3_caps", 0x40},
			{"bit 7 on the wrong word", "fw_caps", 0x80},
			{"no fw3_caps", "", 0},
		} {
			got := render(wrong.word, wrong.bit)
			if !strings.Contains(got, vap+"multicast.inspect=false\n") || strings.Contains(got, "multicast.inspect=enabled") || strings.Contains(got, "multicast.inspect=disabled") {
				t.Fatalf("%s (%s=%#x) must render %smulticast.inspect=false:\n%s", wrong.label, wrong.word, wrong.bit, vap, got)
			}
		}
	}
}

// TestOfficialPushSparseInformKeepsCapGatedRows — the cap gates must
// survive record absorption: a full inform body carrying wifi_caps2 and
// fw3_caps, followed by a sparse body that omits every caps word (a
// heartbeat), leaves the record's words in place (store
// deviceRefreshableKeys), so the next render still carries the acsdfs row
// and multicast.inspect=true rather than silently dropping them.
func TestOfficialPushSparseInformKeepsCapGatedRows(t *testing.T) {
	env := SiteFacts{WLANs: []wireless.Wlan{officialPushEnvelope("corp", "5629b670e3f80a139930d113")}}
	// The fixture record adopted through one full inform (every caps word
	// and the fixture's own passthrough tables on the wire), then one
	// sparse heartbeat that omits them all.
	rec := officialPushRecord()
	full := map[string]any{"model": "U7LT", "version": "6.8.2.15592",
		"wifi_caps": 559857373.0, "wifi_caps2": 48.0, "fw_caps": 3892247871.0, "fw3_caps": 206.0,
		"radio_table": rec.Extra["radio_table"], "if_table": rec.Extra["if_table"]}
	sparse := map[string]any{"model": "U7LT", "version": "6.8.2.15592",
		"inform_as_notif": true, "notif_reason": "sta_join_leave"}
	rec.Absorb(full, time.Unix(1700000000, 0), false)
	rec.Absorb(sparse, time.Unix(1700000060, 0), false)
	for _, k := range []string{"wifi_caps", "wifi_caps2", "fw_caps", "fw3_caps"} {
		if _, ok := rec.Extra[k]; !ok {
			t.Fatalf("sparse inform dropped device-refreshable caps word %q: %v", k, rec.Extra)
		}
	}
	res, err := Render(rec, env)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"radio.2.acsdfs=disabled\n", "wireless.1.multicast.inspect=true\n", "wireless.2.multicast.inspect=true\n"} {
		if !strings.Contains(res.Text, want) {
			t.Fatalf("render after a sparse inform missing %q (cap words lost):\n%s", want, res.Text)
		}
	}
}

// TestOfficialPushAcsdfsFollowsBandNotSlot puts the na radio in the first
// slot: the row must follow the band.
func TestOfficialPushAcsdfsFollowsBandNotSlot(t *testing.T) {
	rec := officialPushRecord()
	radios := rec.Extra["radio_table"].([]any)
	radios[0].(map[string]any)["radio"] = "na"
	radios[1].(map[string]any)["radio"] = "ng"
	res, err := Render(rec, SiteFacts{WLANs: []wireless.Wlan{
		officialPushEnvelope("corp", "5629b670e3f80a139930d113"),
	}})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(res.Text, "radio.1.acsdfs=disabled\n") {
		t.Fatalf("na radio in slot 1 lacks acsdfs:\n%s", res.Text)
	}
	if strings.Contains(res.Text, "radio.2.acsdfs") {
		t.Fatalf("ng radio in slot 2 must not carry acsdfs:\n%s", res.Text)
	}
}

// TestOfficialPushSwitchPortsFromEthernetTable pins the switch rows to the
// preferred inventory source: ethernet_table's num_port outranks the ethN
// names in if_table.
func TestOfficialPushSwitchPortsFromEthernetTable(t *testing.T) {
	rec := officialPushRecord()
	rec.Extra["ethernet_table"] = []any{map[string]any{"num_port": 2.0}}
	res, err := Render(rec, SiteFacts{})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(res.Text, "switch.port.2.name=Port 2\n") {
		t.Fatalf("missing second port pair:\n%s", res.Text)
	}
	if strings.Contains(res.Text, "switch.port.3.") {
		t.Fatalf("unexpected third port pair:\n%s", res.Text)
	}
}

// TestOfficialPushSwitchPortsBounded pins the port cap on the if_table
// inventory: the names are device-reported and each one adds rows.
func TestOfficialPushSwitchPortsBounded(t *testing.T) {
	rec := officialPushRecord()
	eths := make([]any, 0, maxEthPorts+1)
	for i := 0; i <= maxEthPorts; i++ {
		eths = append(eths, map[string]any{"name": "eth" + strconv.Itoa(i)})
	}
	rec.Extra["if_table"] = eths
	res, err := Render(rec, SiteFacts{})
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Count(res.Text, ".opmode=switch\n"); got != maxEthPorts {
		t.Fatalf("switch port pairs = %d, want %d", got, maxEthPorts)
	}
}

// officialPushEnvelope is one both-band WPA-PSK network on VLAN 42. The
// values are synthetic (the capture carries no network values); the
// both-band default matches deltas.json's added-network scenario.
func officialPushEnvelope(name, id string) wireless.Wlan {
	return wireless.Wlan{Name: name, SSID: name, Security: "wpa-p",
		Passphrase: "correcthorse", VLAN: 42, Enabled: true, ID: id, Band: "both"}
}

// baseCfgRows parses the vendored base.cfg into its key=value rows
// (comment lines dropped).
func baseCfgRows(t *testing.T) []string {
	t.Helper()
	raw, err := os.ReadFile(evidenceDir + "/base.cfg")
	if err != nil {
		t.Fatalf("vendored base.cfg missing: %v", err)
	}
	var rows []string
	for _, ln := range strings.Split(string(raw), "\n") {
		if ln == "" || strings.HasPrefix(ln, "#") {
			continue
		}
		rows = append(rows, ln)
	}
	return rows
}

// assertRowsInBaseCfg pins the expected rows to the vendored evidence:
// each row must appear in base.cfg, in the given order (an ordered
// subsequence), so the goldens cannot drift from the capture silently.
func assertRowsInBaseCfg(t *testing.T, rows []string) {
	t.Helper()
	base := baseCfgRows(t)
	i := 0
	for _, want := range rows {
		found := false
		for ; i < len(base); i++ {
			if base[i] == want {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("expected row %q not found in vendored base.cfg (remaining rows after the last match; the evidence file and the golden disagree)", want)
		}
	}
}

// assertBlockInRender pins a contiguous, ordered row block in the render.
// Section headers ("# …") are render/document structure, not capture rows —
// base.cfg is a headerless classified subtraction — so only the key=value
// rows are tied to the evidence.
func assertBlockInRender(t *testing.T, sys string, rows []string) {
	t.Helper()
	block := strings.Join(rows, "\n") + "\n"
	if !strings.Contains(sys, block) {
		t.Fatalf("render missing the contiguous block:\n%s\n--- render tail ---\n%s",
			block, sys[strings.Index(sys, "# connectivity"):])
	}
	var evidence []string
	for _, r := range rows {
		if !strings.HasPrefix(r, "#") {
			evidence = append(evidence, r)
		}
	}
	assertRowsInBaseCfg(t, evidence)
}

// TestOfficialPushU7LTModelClassRows — the model-class row set of the
// official push, per section, in the capture's internal order. The
// cap-gated sections (mark, switch, acsdfs) assert their PRESENT shapes
// here; TestRenderGolden pins their ABSENCE on a caps-less record and
// TestOfficialPushCapGatesBitExact pins each gate to its word and bit.
func TestOfficialPushU7LTModelClassRows(t *testing.T) {
	rec := officialPushRecord()
	res, err := Render(rec, SiteFacts{WLANs: []wireless.Wlan{officialPushEnvelope("corp", "5629b670e3f80a139930d113")}})
	if err != nil {
		t.Fatal(err)
	}
	sys := res.Text

	// Radio shape the capture pins: phyname/antenna rows byte-exact.
	assertBlockInRender(t, sys, []string{"radio.1.phyname=wifi0"})
	assertBlockInRender(t, sys, []string{"radio.2.phyname=wifi1"})
	assertBlockInRender(t, sys, []string{"radio.1.antenna.gain=3"})
	assertBlockInRender(t, sys, []string{"radio.2.antenna.gain=3"})
	assertBlockInRender(t, sys, []string{"radio.1.antenna=-1"})
	assertBlockInRender(t, sys, []string{"radio.2.antenna=-1"})

	// acsdfs: na radio only, between the antenna family and the per-vap
	// status rows (base.cfg:35 — antenna.gain, antenna, acsdfs, status).
	if !strings.Contains(sys, "radio.2.acsdfs=disabled\n") {
		t.Fatalf("na radio missing acsdfs:\n%s", sys)
	}
	if strings.Contains(sys, "radio.1.acsdfs") {
		t.Fatalf("ng radio must not carry acsdfs (band-gate hypothesis, base.cfg has the row on radio.2 only):\n%s", sys)
	}
	acsAt := strings.Index(sys, "radio.2.acsdfs=disabled\n")
	if strings.Index(sys, "radio.2.antenna=-1\n") >= acsAt || acsAt >= strings.Index(sys, "radio.2.devname=") {
		t.Fatalf("radio.2.acsdfs must sit between the antenna family and the per-vap rows:\n%s", sys)
	}

	// # mark — cap-gated (wifi_caps bit 19); capture order 46-57.
	assertBlockInRender(t, sys, []string{
		"# mark",
		"mark.1.name=guest",
		"mark.1.bits=2",
		"mark.1.shift=30",
		"mark.1.location=skb",
		"mark.2.name=vapid",
		"mark.2.bits=5",
		"mark.2.shift=11",
		"mark.2.location=ubnt",
		"mark.3.name=associd",
		"mark.3.bits=11",
		"mark.3.shift=0",
		"mark.3.location=ubnt",
	})

	// # qos / # mac acl — the zero-limits / zero-blocks shapes (58, 71).
	assertBlockInRender(t, sys, []string{"# qos", "qos.status=disabled"})
	assertBlockInRender(t, sys, []string{"# mac acl", "macacl.status=disabled"})

	// # bridge mgmt instance — capture order 42-45.
	assertBlockInRender(t, sys, []string{
		"bridge.1.devname=br0",
		"bridge.1.fd=1",
		"bridge.1.stp.status=disabled",
		"bridge.1.port.1.devname=eth0",
	})

	// # resolv — capture order 76-78.
	assertBlockInRender(t, sys, []string{
		"# resolv",
		"resolv.status=enabled",
		"resolv.nameserver.1.status=disabled",
		"resolv.nameserver.2.status=disabled",
	})

	// ebtables: the official two-row prefix (79-80); the EAPOL broute cmd
	// that follows is this controller's factory-echo row, not capture
	// evidence.
	assertBlockInRender(t, sys, []string{
		"ebtables.status=enabled",
		"ebtables.add_vlan.status=disabled",
	})

	// The five disabled filtering subsystems (81-85): the first two rows
	// contiguous under one header, the rest in capture order.
	assertBlockInRender(t, sys, []string{"iptables.status=disabled", "ip6tables.status=disabled"})
	for _, row := range []string{"redirector.status=disabled", "ipset.status=disabled", "dnsmasq.status=disabled"} {
		if !strings.Contains(sys, row+"\n") {
			t.Fatalf("render missing %q:\n%s", row, sys)
		}
	}
	assertRowsInBaseCfg(t, []string{
		"iptables.status=disabled",
		"ip6tables.status=disabled",
		"redirector.status=disabled",
		"ipset.status=disabled",
		"dnsmasq.status=disabled",
	})

	// # switch — cap-gated (fw_caps bit 4); capture order 86-91, one port.
	assertBlockInRender(t, sys, []string{
		"# switch",
		"switch.status=disabled",
		"switch.vlan.status=disabled",
		"switch.jumboframes=disabled",
		"switch.dot1x.status=disabled",
		"switch.port.1.name=Port 1",
		"switch.port.1.opmode=switch",
	})
}

// TestOfficialPushSwitchPortCount — the switch.port rows follow the eth
// inventory (ethPortNames), not a model literal: a 2-port record renders
// two port pairs. Only the port.1 pair is
// capture-evidenced (the vendored U7LT has one port); the port.2 rows
// are driver behavior, so they assert against the render alone.
func TestOfficialPushSwitchPortCount(t *testing.T) {
	rec := officialPushRecord()
	rec.Extra["if_table"] = []any{
		map[string]any{"name": "eth0"},
		map[string]any{"name": "eth1"},
	}
	res, err := Render(rec, SiteFacts{WLANs: []wireless.Wlan{officialPushEnvelope("corp", "id1")}})
	if err != nil {
		t.Fatal(err)
	}
	assertBlockInRender(t, res.Text, []string{
		"switch.port.1.name=Port 1",
		"switch.port.1.opmode=switch",
	})
	if !strings.Contains(res.Text, "switch.port.2.name=Port 2\nswitch.port.2.opmode=switch\n") {
		t.Fatalf("2-port record must render a second port pair:\n%s", res.Text)
	}
}

// TestOfficialPushDeltasBothBandSameVlan — deltas.json: the rows one
// added both-band network contributes on a site that already has one on
// the same VLAN, by first key segment, as observed on the capture's
// controller. The render's added-key counts must reproduce the capture
// for every section the renderer fully models: wireless 66 (29 base rows
// + bga_filter + multicast.inspect per vap, + the four ng minrate rows)
// and radio 6 (virtual companions carry devname/status/mode), bridge 2
// (the two new bridge ports). The wireless placement and the virtual
// mode value are pinned below on the two-network render.
//
// Two capture deltas are recorded residuals, each with its own gate —
// the golden pins the CURRENT counts so the residuals cannot drift
// silently either:
//
//   - aaa 54 vs capture 56: the capture's controller additionally writes
//     one per-vap row this renderer cannot model yet — aaa.N.iapp_key, a
//     controller-generated per-WLAN secret (x_iapp_key; the log_level row
//     is ruled out: the jar default never emits it, wireless.go §4.1
//     note). Modeling it needs WLAN-secret plumbing (like the users.1
//     password cache), not a row literal.
//   - netconf 0 vs capture 12: the official controller numbers one
//     netconf instance per VAP; this renderer deliberately echoes the
//     FACTORY inventory instead (one instance per stored radio,
//     vap-count-invariant — emitNetconfSection: netconf tree changes
//     restart the net plugin and can drop management connectivity; the
//     zz gate keeps netconf unmanaged-identical). Per-VAP instances stay behind a
//     device-validated apply, not a row literal.
//
// The counts use a naive added-key diff (rows present in the two-network
// render, absent from the one-network render). The aaa instance indexes
// renumber between the renders (vaps interleave); the counts stay exact
// because every moved instance is replaced by an added one with the same
// row count — the diff measures what the added network contributes,
// which is what deltas.json records.
func TestOfficialPushDeltasBothBandSameVlan(t *testing.T) {
	rec := officialPushRecord()
	env := []wireless.Wlan{officialPushEnvelope("corp", "id-corp")}
	resA, err := Render(rec, SiteFacts{WLANs: env})
	if err != nil {
		t.Fatal(err)
	}
	resB, err := Render(rec, SiteFacts{WLANs: append(append([]wireless.Wlan{}, env...), officialPushEnvelope("lab", "id-lab"))})
	if err != nil {
		t.Fatal(err)
	}
	seenA := rowKeySet(resA.Text)
	added := map[string]int{}
	for k := range rowKeySet(resB.Text) {
		if !seenA[k] {
			seg := k
			if i := strings.IndexByte(k, '.'); i >= 0 {
				seg = k[:i]
			}
			added[seg]++
		}
	}

	// What the added network contributes, row by row: each radio hosts
	// its second vap as a virtual companion whose mode row is `master`
	// (devname/status/mode in that order, rust-apctl wlan.rs:486-495);
	// the ng vap alone gains the four minrate rows with the capture's
	// values (minrate_cck_rates.status is a raw bool).
	for _, want := range []string{
		"radio.1.virtual.1.devname=", "radio.1.virtual.1.status=enabled\nradio.1.virtual.1.mode=master\n",
		"radio.2.virtual.1.devname=", "radio.2.virtual.1.status=enabled\nradio.2.virtual.1.mode=master\n",
		"minrate_data=1000\n", "minrate_cck_rates.status=true\n",
	} {
		if !strings.Contains(resB.Text, want) {
			t.Fatalf("two-network render missing %q:\n%s", want, resB.Text)
		}
	}
	if strings.Contains(resB.Text, "minrate_cck_rates.status=enabled") || strings.Count(resB.Text, "minrate_cck_rates.status=") != 2 {
		t.Fatalf("exactly the two ng vaps carry minrate_cck_rates.status, spelled true:\n%s", resB.Text)
	}

	// Expected counts: the capture's (deltas.json, asserted below) minus
	// the two recorded residuals — the aaa iapp_key pair and the netconf
	// per-VAP instances.
	want := map[string]int{
		"wireless": 66, "aaa": 54, "netconf": 0, "radio": 6, "bridge": 2,
	}
	for seg, n := range want {
		if added[seg] != n {
			t.Fatalf("added %s rows = %d, want %d (all segments: %v)", seg, added[seg], n, added)
		}
	}
	for seg := range added {
		if _, ok := want[seg]; !ok {
			t.Fatalf("section %q gained rows (%d) — no other section may gain rows from an added network (all: %v)", seg, added[seg], added)
		}
	}

	// Evidence-tying: the vendored deltas.json carries the capture's
	// counts; everything but the aaa iapp_key residual must match it.
	raw, err := os.ReadFile(evidenceDir + "/deltas.json")
	if err != nil {
		t.Fatalf("vendored deltas.json missing: %v", err)
	}
	var deltas struct {
		AddedBySection map[string]int `json:"added_by_section"`
	}
	if err := json.Unmarshal(raw, &deltas); err != nil {
		t.Fatalf("deltas.json: %v", err)
	}
	capture := map[string]int{"wireless": 66, "aaa": 56, "netconf": 12, "radio": 6, "bridge": 2}
	for seg, n := range capture {
		if deltas.AddedBySection[seg] != n {
			t.Fatalf("vendored deltas.json says %s=%d, golden expects %d — the evidence file and this test disagree", seg, deltas.AddedBySection[seg], n)
		}
	}
	if len(deltas.AddedBySection) != len(capture) {
		t.Fatalf("vendored deltas.json carries unexpected sections: %v", deltas.AddedBySection)
	}
}

// rowKeySet parses a rendered system_cfg into its key set (headers and
// blank lines dropped).
func rowKeySet(sys string) map[string]bool {
	m := map[string]bool{}
	for _, ln := range strings.Split(sys, "\n") {
		if ln == "" || strings.HasPrefix(ln, "#") {
			continue
		}
		if i := strings.IndexByte(ln, '='); i > 0 {
			m[ln[:i]] = true
		}
	}
	return m
}
