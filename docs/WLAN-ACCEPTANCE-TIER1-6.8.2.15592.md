# Tier-1 WLAN acceptance evidence template — U7LT / U7MP / U7MSH / U7LR (fw 6.8.2.15592)

This is a **NOT RUN** evidence template for the four Tier-1 qca956x sibling
models, not an acceptance claim. No bench hardware exists for any of them, so
no case below has been performed; per the status rule, `NOT RUN` is not a
result and none of these models may be described as accepted. The models are
supported at the **parameter level** (fixtures + table-driven pins,
`internal/server/systemcfg/tier1_models_test.go`; matrix and evidence in
`docs/PROTOCOL-systemcfg-system.md` §7) on the
`6.8.2.15592` firmware line of the bench U7PG2 (shown for U7LT by the
vendored official-controller capture, assumed for U7MP, U7MSH and U7LR).

Copy the methodology verbatim from
[`WLAN-ACCEPTANCE-6.8.2.15592.md`](WLAN-ACCEPTANCE-6.8.2.15592.md): the
status vocabulary (`PROVEN` / `FAILED` / `BLOCKED` / `NOT RUN`), the
run-identity and safety record, the redaction rules, and the exact
evidence fields. This file carries the per-model matrices so a future
operator can run any one of them independently.

## Parameter expectations (what a live push should carry)

Every row below is fixture-pinned; a live run must confirm the device
accepts them (cfgversion echo, `vap_table` RUN, and — critically for
U7MP — no net-plugin or bridge restart beyond the expected WLAN apply):

| fact | U7LT | U7MP | U7MSH | U7LR |
|---|---|---|---|---|
| `switch.port.N` pairs (`Port N` / `opmode=switch`) | 1 | **1 or 2** (see caveat) | 1 | 1 |
| `radio.1/2.antenna.gain` (ng/na) | 3 / 3 | 8 / 8 | 3 / 4 | 3 / 3 |
| `radio.2.acsdfs=disabled` (na only) | yes | yes | yes | yes |
| `wireless.<n>.multicast.inspect=false` (no fw3_caps echo; `true` if the live record carries fw3_caps bit 7) | yes | yes | yes | yes |
| ng minrate rows on the ng vap (`minrate_cck_rates.status=true`) | yes | yes | yes | yes |
| `# mark` + `# switch` sections (borrowed caps carry the bits) | yes | yes | yes | yes |
| ledbar block | none | none | none | none |
| `radio.outdoor` (registry `outdoorModeSupport`) | `disabled` | `disabled` until an outdoor intent is modeled | `disabled` until an outdoor intent is modeled | `disabled` |

Record-shaped caveats a live inform should resolve (recorded hypotheses,
docs/PROTOCOL-systemcfg-system.md §7 residuals): the builtin-vs-flat
antenna echo split (output-invariant); the U7MP `if_table` row shape —
when no `ethernet_table` is reported the pairs follow the distinct
`ethN` names in `if_table`, and the
bench two-port U7PG2 reports a single `{eth0, num_port 2}` row, so a live
U7MP may render one pair (pinned by `TestTier1BenchShapeIfTable`) — in
which case the C3 risk below does not apply to it; and the actual Tier-1
caps words (fixtures borrow the bench U7PG2's — a live device that
reports different cap bits must gate rows accordingly, which is the
record-driven contract working as designed).

## Acceptance matrix

The case set is the bench template's, unchanged; the pass criteria are
identical, so they are stated once and shared. Statuses below apply to
**all four models** until a per-model run fills them in — copy the block
per model when running.

| ID | Required case and pass criteria (see bench template for full text) | Status | Evidence refs |
| --- | --- | --- | --- |
| A1 | Factory adoption (discovery, adoption push, key rotation, first provisioning, settle) | `NOT RUN` | No bench hardware for this model. Parameter-level support only; emission pinned by `tier1_models_test.go`. |
| A2 | Restart with retained key (re-inform, retained cfg, no boot-race) | `NOT RUN` | Same environment condition. |
| B1 | WPA-Personal association, DHCP, allowed traffic (both bands as applicable) | `NOT RUN` | Same environment condition. |
| B2 | Open association, DHCP, allowed traffic | `NOT RUN` | Same environment condition. |
| B3 | Tagged VLAN: client DHCP on the tagged subnet; 802.1Q observed on the uplink | `NOT RUN` | Same environment condition. |
| B4 | WPA3-Personal (SAE-only) association (emission jar-pinned, live-proven on U7PG2 only) | `NOT RUN` | Same environment condition. |
| B5 | WPA2/WPA3 transition association (both client classes) | `NOT RUN` | Same environment condition. |
| C1 | SSID/passphrase/VLAN update propagation (old credentials stop working) | `NOT RUN` | Same environment condition. |
| C2 | WLAN deletion / VAP disappearance without reboot | `NOT RUN` | Same environment condition. |
| C3 | Bridge-apply survival on WLAN-count change — **highest-risk row for U7MP when its live record lists eth1**: the 2-row `if_table` record renders an extra bridge port (eth1) and switch port; the apply must keep the AP reachable | `NOT RUN` | Same environment condition. |
| D1 | Multiple WLANs on both radios (per-radio coverage) | `NOT RUN` | Same environment condition. |
| E1 | AP lost/recovery (lost mark within the window, reconnect, service recovery) | `NOT RUN` | Same environment condition. |
| F1 | Controller-side deletion and re-adoption path | `NOT RUN` | Same environment condition. |
| F2 | Factory reset, deletion, re-adoption with minimum WLAN check | `NOT RUN` | Same environment condition. |

## Per-model run notes

- **U7LT** — the only Tier-1 model with direct capture evidence for its
  class rows (the vendored official-push reference is a U7LT capture);
  the live run closes the loop by confirming what the capture already
  pins byte-for-byte.
- **U7MP** — the only 2-port model: **if** its live `if_table` lists
  `eth1`, the render carries an extra `switch.port.2`, `bridge.1.port`
  eth member, and netconf/bridge inventory rows, and the C3 bridge-apply
  row carries the model's specific risk. Record the live `if_table` first:
  the bench two-port U7PG2 reports a single row, which renders one pair.
- **U7MSH** — the only model with split per-band gains (na 4); the na
  `radio.2.antenna.gain=4` row is the unique byte to watch.
- **U7LR** — the catalog lists a higher ng tx ceiling (max 24; no inform observed); a
  txpower-intent round should validate against the live record's
  `min_txpower`/`max_txpower` echo, not the catalog value.
