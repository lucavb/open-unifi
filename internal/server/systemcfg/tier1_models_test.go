package systemcfg

// tier1_models_test.go — Tier-1 qca956x sibling fixtures: U7LT
// (UAP-AC-Lite), U7MP (UAP-AC-Mesh-Pro), U7MSH (UAP-AC-Mesh), U7LR
// (UAP-AC-LR). They are rendered with the bench U7PG2's class shape on the
// 6.8.2.15592 firmware line (shown for U7LT by the vendored capture,
// assumed for the other three). Support is parameter-level: the only
// model-keyed branch is the ledbar block (ledbarModels, U7PG2 only), and
// every per-model row asserted below is driven by the fixture record the
// way a live inform supplies it.
//
// Per-model facts and their evidence (full citations in
// docs/PROTOCOL-systemcfg-system.md §7):
//
//   - eth ports — oddparts/unifi-emu catalog model_profiles.json
//     (controller-hardware-DB-derived) and the UniFi AC AP datasheet
//     agree: U7LT/U7MSH/U7LR one GE port, U7MP two (eth0 uplink +
//     eth1). U7LT is additionally capture-proven: the vendored base.cfg
//     carries exactly one switch.port.1 pair. How many if_table ROWS a
//     live two-port device reports is unobserved: the bench U7PG2 (two
//     physical ports per its port_table) reports ONE row, {eth0,
//     num_port 2}, with has_eth1=false — so a live U7MP may well report
//     one row and render one switch.port pair (see tier1Record).
//   - antenna gains — the controller's deviceModels registry
//     (community extraction of the controller JS, unversioned),
//     cross-validated on both anchors: registry U7PG2 3/3 = the bench
//     record's builtin_ant_gain 3/3, registry U7LT 3/3 = base.cfg
//     antenna.gain=3. U7MP 8/8; U7MSH ng 3 / na 4; U7LR 3/3.
//   - antenna echo shape — U7LT and U7LR use the bench
//     record's builtin_antenna+builtin_ant_gain shape; U7MP and U7MSH are modeled
//     with the flat antenna_gain field. Which split a live Tier-1
//     inform reports is unobserved (recorded hypothesis; the split is
//     not tied to the physical antenna type), but the rendered
//     radio.<n>.antenna.gain row is identical under either split
//     (antennaGain: builtin_antenna → builtin_ant_gain, else
//     antenna_gain) — these fixtures pin the OUTPUT, not the echo
//     shape.
//
// The caps words are borrowed from the bench U7PG2's 6.8.2.15592 live
// record (the zz harness mirrors that inform; no Tier-1 caps capture
// exists) and carry every official-push gate: fw_caps bit 4 (switch),
// wifi_caps bit 19 (mark), wifi_caps2 bit 4 (acsdfs), wifi_caps bit 6
// (bga_filter). No fw3_caps is carried — as on the bench record, whose
// inform omits the word — so multicast.inspect renders "false"
// (fw3_caps bit 7 unset, X.getInt default 0).

import (
	"fmt"
	"strings"
	"testing"

	"github.com/lucavb/open-unifi/internal/store"
	"github.com/lucavb/open-unifi/internal/wireless"
)

// tier1Model is one parameter-level model entry: the per-model record
// facts only. Everything else (row set, section order, cap gates) is
// the shared class shape.
type tier1Model struct {
	model   string   // inform model ID
	ports   []string // physical ethN ports: if_table rows → switch.port.N pairs
	builtin bool     // builtin_antenna+builtin_ant_gain echo shape vs flat antenna_gain
	ng      float64  // ng antenna gain (dBi)
	na      float64  // na antenna gain (dBi)
}

// tier1Models is the supported Tier-1 qca956x set in plan order
// (U7LT → U7MP → U7MSH → U7LR). U7LT doubles as the official-push
// golden record (officialPushRecord): its radio values and single port
// are capture facts (base.cfg radio.1/2, switch.port.1).
var tier1Models = []tier1Model{
	{model: "U7LT", ports: []string{"eth0"}, builtin: true, ng: 3, na: 3},
	{model: "U7MP", ports: []string{"eth0", "eth1"}, builtin: false, ng: 8, na: 8},
	{model: "U7MSH", ports: []string{"eth0"}, builtin: false, ng: 3, na: 4},
	{model: "U7LR", ports: []string{"eth0"}, builtin: true, ng: 3, na: 3},
}

// tier1Record builds a Tier-1 fixture record: a minimal subset of
// the bench U7PG2 live inform with the entry's per-model facts swapped in. Radio names
// are wifi0/wifi1 (ng/na), the bench and capture spelling.
//
// if_table carries one row per entry port (no num_port; the bench-shape
// record in TestTier1BenchShapeIfTable stamps the device-reported
// counter instead). The multi-row
// eth0+eth1 shape is the U7MP HYPOTHESIS: the bench U7PG2 — a two-port
// device on the same qca956x family and firmware line — reports a
// SINGLE row {eth0, num_port 2} with has_eth1=false (zz harness record).
// ethPortNamesFromIfTable counts DISTINCT ethN names and ignores the
// counter, so the port list drives the switch.port rows: a live U7MP
// reporting the bench shape renders one pair, which is the resolver's
// correct output for that record, not a failure.
func tier1Record(m tier1Model) store.Device {
	radios := make([]any, 0, 2)
	for i, band := range []struct {
		radio string
		gain  float64
	}{{"ng", m.ng}, {"na", m.na}} {
		row := map[string]any{"name": fmt.Sprintf("wifi%d", i), "radio": band.radio,
			"channel": "0", "tx_power_mode": "auto", "tx_power": "auto"}
		if m.builtin {
			row["builtin_antenna"] = true
			row["builtin_ant_gain"] = band.gain
		} else {
			row["antenna_gain"] = band.gain
		}
		radios = append(radios, row)
	}
	eths := make([]any, 0, len(m.ports))
	for _, p := range m.ports {
		eths = append(eths, map[string]any{"name": p})
	}
	return store.Device{
		MAC: "aabbccddeeff", Model: m.model, State: store.StateAdopted,
		CfgVersion: "aaaa", AppliedCfg: "aaaa",
		Extra: store.JSONMap{
			"fw_caps": 3892247871.0, "fw2_caps": 1208549376.0,
			"wifi_caps": 559857373.0, "wifi_caps2": 48.0,
			"radio_table": radios,
			"if_table":    eths,
		},
	}
}

// TestTier1ModelRenders — each Tier-1 sibling renders the full
// official-push provisioning for one both-band WPA-PSK network with its
// per-model facts: radio identity, per-model antenna gains, and the
// port-count-driven switch rows; plus the shared class shape (acsdfs
// na-only, multicast.inspect everywhere, ng-only minrate, cap-gated
// mark). Acceptance is NOT RUN for all four (no bench hardware) —
// these pins are the parameter-level contract a live round must
// confirm; see docs/WLAN-ACCEPTANCE-TIER1-6.8.2.15592.md.
func TestTier1ModelRenders(t *testing.T) {
	for _, m := range tier1Models {
		t.Run(m.model, func(t *testing.T) {
			rec := tier1Record(m)
			res, err := Render(rec, SiteFacts{WLANs: []wireless.Wlan{
				officialPushEnvelope("corp", "5629b670e3f80a139930d113"),
			}})
			if err != nil {
				t.Fatal(err)
			}
			sys := res.Text
			need := func(row string) {
				if !strings.Contains(sys, row+"\n") {
					t.Fatalf("render missing %q:\n%s", row, sys)
				}
			}
			// forbid takes a key prefix: any value of it is a violation.
			forbid := func(prefix string) {
				if strings.Contains(sys, "\n"+prefix) {
					t.Fatalf("render must not carry %q:\n%s", prefix, sys)
				}
			}

			// Radio identity and per-model antenna gains (the only
			// per-model wireless rows).
			need("radio.1.phyname=wifi0")
			need("radio.2.phyname=wifi1")
			need(fmt.Sprintf("radio.1.antenna.gain=%d", int(m.ng)))
			need(fmt.Sprintf("radio.2.antenna.gain=%d", int(m.na)))
			need("radio.outdoor=disabled")

			// Class shape: acsdfs on the na radio only (wifi_caps2 bit 4
			// + band gate).
			need("radio.2.acsdfs=disabled")
			forbid("radio.1.acsdfs")

			// Wireless compound: multicast.inspect on every vap (raw bool
			// from fw3_caps bit 7 — no fw3_caps on the record, so false);
			// the minrate product-default rows on the ng vap only.
			need("wireless.1.multicast.inspect=false")
			need("wireless.2.multicast.inspect=false")
			for _, row := range []string{
				"wireless.1.minrate_data=1000",
				"wireless.1.beacon_rate=1000",
				"wireless.1.mgmt_rate=1000",
				"wireless.1.minrate_cck_rates.status=true",
			} {
				need(row)
			}
			forbid("wireless.2.minrate_data")

			// Cap-gated sections present (the borrowed words carry the
			// bits): the mark block, and the switch rows following the
			// eth inventory — exactly len(ports) port pairs, no more.
			need("mark.1.name=guest")
			for i := range m.ports {
				need(fmt.Sprintf("switch.port.%d.name=Port %d", i+1, i+1))
				need(fmt.Sprintf("switch.port.%d.opmode=switch", i+1))
			}
			forbid(fmt.Sprintf("switch.port.%d.name=", len(m.ports)+1))

			// No ledbar block: the Tier-1 class is not in ledbarModels
			// ({U7PG2} only; the hardware bit is out of scope for
			// Tier-1 — docs/PROTOCOL-systemcfg-system.md §6).
			forbid("ledbar.status=")
		})
	}
}

// TestTier1BenchShapeIfTable — the if_table shape the bench actually
// reports for a two-port device: ONE row {eth0, num_port 2} with
// has_eth1=false (zz harness record, U7PG2). A live U7MP reporting that
// shape renders exactly one switch.port pair and no eth1 rows anywhere
// (the port list, not the num_port counter, drives the inventory) — the
// acceptance template's U7MP expectations are conditional on this.
func TestTier1BenchShapeIfTable(t *testing.T) {
	var mp tier1Model
	for _, m := range tier1Models {
		if m.model == "U7MP" {
			mp = m
		}
	}
	rec := tier1Record(mp)
	rec.Extra["if_table"] = []any{map[string]any{"name": "eth0", "num_port": 2.0}}
	rec.Extra["has_eth1"] = false
	res, err := Render(rec, SiteFacts{WLANs: []wireless.Wlan{
		officialPushEnvelope("corp", "5629b670e3f80a139930d113"),
	}})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"switch.port.1.name=Port 1\n", "switch.port.1.opmode=switch\n"} {
		if !strings.Contains(res.Text, want) {
			t.Fatalf("bench-shape record missing %q:\n%s", want, res.Text)
		}
	}
	for _, wrong := range []string{"switch.port.2.", "eth1"} {
		if strings.Contains(res.Text, wrong) {
			t.Fatalf("bench-shape record must not carry %q (num_port is not a port list):\n%s", wrong, res.Text)
		}
	}
}
