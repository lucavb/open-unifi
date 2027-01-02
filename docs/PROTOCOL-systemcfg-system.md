# system_cfg model- and system-class sections — the official-push closure (2026-12-30)

Companion to `PROTOCOL-systemcfg-wireless.md` (the `radio.*`/`aaa.*`/`wireless.*`
compound): this document owns the rest of the `system_cfg` section inventory —
which rows the renderer emits, where each row's authority comes from, and every
recorded residual of the 2026-12-30 official-push closure that added the
model-class rows the official controller pushes and this renderer did not.

## 1. Evidence base

The authority for the closure is a vendored, byte-exact copy of a
classification of one real **official-controller** `system_cfg` push to a
UAP-AC-Lite (`U7LT`) at firmware `6.8.2.15592` — the same firmware line as the
bench U7PG2 — published in `jacobalberty/go-unifi` and vendored under
`docs/evidence/U7LT-6.8.2.15592/` (blob SHAs, source commit, and license in
the directory README):

- **`base.cfg`** — the model-class key set in document order (a classified
  subtraction of one provisioned document; never observed with zero
  networks). Proves the row set and each section's internal order.
- **`deltas.json`** — per-section added-row counts for one added both-band
  network on a site that already has one on the same VLAN: wireless 66,
  aaa 56, netconf 12, radio 6, bridge 2.
- **`classes.txt`** — the full key-pattern classification (model / network /
  site / tunable; `secret` marks credential patterns). The site-class keys
  (`unifi.*`, `users.*`, `syslog.*`, `sshd.*`, `ntpclient.*`) match
  the site-facts sections render.go already owns — no conflict (`mesh.*`,
  `netconsole.*`, `system.*` and `locale.timezone` are site-class too and
  are not emitted).

Cross-references: **rust-apctl** (`antoniocosta` lane clone, byte-verified
against official pushes for the U6/U7 qca956x class) pins section-header
spellings, per-row positions among rows the subtraction removed (tunable/site
keys), and the capability bits. The decompiled jar in the local workspace
(`tmpwork/`, PROTOCOL-mgmt.md §3) remains the authority for the sections it
actually contains — but it predates or omits most of the closure sections, so
the capture outranks it for these rows.

## 2. Closure row inventory

Every row below is new drift vs both the factory baseline and the applied
baseline of the bench U7PG2 until its one-time re-provision (§5.10). Citations
are `base.cfg` line numbers.

| section | rows | value authority | gate |
|---|---|---|---|
| `# mark` | `mark.1` guest/2/30/skb, `mark.2` vapid/5/11/ubnt, `mark.3` associd/11/0/ubnt (name/bits/shift/location, 12 rows; base.cfg:46-57) | capture | `wifi_caps` bit 19 (`hasWifiCapability(0x80000)`) |
| `# qos` | `qos.status=disabled` (58) | capture: no usergroup carries rate limits, and none are modeled | none (always) |
| `# mac acl` | `macacl.status=disabled` (71) | capture: zero MAC-filter blocks; blocked clients ride the `mgmt_cfg` `blocked_sta` wire (adoption/blockedsta.go), not system_cfg | none (always) |
| `# resolv` | `resolv.status=enabled`, `resolv.nameserver.{1,2}.status=disabled` (76-78) | capture; the controller-driven rows this site model does not carry (`resolv.host.<n>.name`, `resolv.nameserver.<n>.ip`, `resolv.search`) are unclassified by the capture and unmodeled (residual 11) | none (always) |
| `# ebtables` | `ebtables.add_vlan.status=disabled` between `ebtables.status` and the rule rows (79-80) | capture + rust-apctl net.rs:210-218 | none (always) |
| `# iptables` | `iptables.status=disabled`, `ip6tables.status=disabled` (81-82; one header for both) | capture | none (always) |
| `# redirector` / `# ipset` / `# dnsmasq` | `*.status=disabled` each (83-85; own headers) | capture | none (always) |
| `# switch` | `switch.{status,vlan.status,jumboframes,dot1x.status}=disabled` + `switch.port.N.name="Port N"` / `switch.port.N.opmode=switch` per port (86-91) | capture: nothing about the AP's hardware switch is managed; port inventory from `ethPortNames` (ethernet_table `num_port` sum → if_table distinct ethN → uplink → `eth0`) | `fw_caps` bit 4 (`hasCapability(0x10)`) |
| `radio.<n>.acsdfs` | `radio.N.acsdfs=disabled` on the na radio, between the antenna family and the per-vap rows (35) | capture value (the controller's per-radio DFS allowance is not modeled); rust-apctl wlan.rs:341,438 | na band + `wifi_caps2` bit 4 |

Wireless-compound rows of the same closure (documented in
PROTOCOL-systemcfg-wireless.md §14, listed here for completeness):
`radio.<n>.virtual.<m>.mode=master`, `wireless.<n>.multicast.inspect`
(`fw3_caps` bit 7 value, unconditional emission), and the ng minimum-rate
default rows (`minrate_data`/`beacon_rate`/`mgmt_rate`=1000,
`minrate_cck_rates.status=true`; both wireless rows are raw-bool rows,
`true`/`false`).

Capability gates are record-driven (`render.hasCap`: `(caps & mask) == mask`,
`X.getInt` default 0 — an unreported caps word means the capability is
unsupported, so e.g. the unit fixtures with `fw_caps=1024` render no mark/switch
sections; the caps words are device-refreshable inform fields, store
`deviceRefreshableKeys`, so a sparse heartbeat cannot strip a gate). The bit
assignments come from rust-apctl's byte-verified cap table
(`apcfg/src/lib.rs`). The vendored capture carries no caps words: the bits
are observed only on the bench U7PG2's live record (`fw_caps=3892247871`,
`wifi_caps=559857373`, `wifi_caps2=48`; no `fw3_caps`, so `multicast.inspect`
renders `false` there) and are unobserved for the Tier-1 models (§7).

Goldens: `internal/server/systemcfg/officialpush_golden_test.go` — the
model-class row set per section in capture order (tied to the vendored
base.cfg at runtime), the port-count driver, and the deltas.json added-row
counts. `TestRenderGolden` pins the correct ABSENCE of the cap-gated sections
on a caps-less record.

## 3. Whole-document section order (recorded deviation)

The capture is a classified subtraction, not a full document, so it proves
per-section order only. The renderer's assembly order — `# unifi`, `# users`,
ledbar, wireless compound (incl. `# vlan`/`# bridge`/`# netconf`/`# dhcpc`),
`# mark`/`# qos`/`# mac acl`, `# connectivity`, `# syslog`, sshd rows,
`# route`, `# resolv`, `# ntpclient`, `# ebtables` + echo rows,
`# iptables` family, `# switch`, admin passthrough — is the live-proven one
(every prior push to the bench U7PG2 was device-confirmed) and deviates from
the official document order (rust-apctl's byte-verified driver): there,
`connectivity` precedes the vlan/bridge/netconf wiring, `mark`/`qos`/`mac acl`
sit between the bridge and netconf sections, and the iptables family precedes
syslog/sshd/ntpclient/switch. The device parser is order-insensitive
(`zzParseCfg`: row order is not a fact) and every past push applied cleanly,
so the deviation is recorded, not remediated; a future resequencing needs its
own device-validated apply.

## 4. deltas.json reconciliation

`TestOfficialPushDeltasBothBandSameVlan` reproduces the capture's added-key
counts for one more both-band WPA-PSK network on the same VLAN:

| segment | capture | render | math / residual |
|---|---|---|---|
| wireless | 66 | **66** | ng vap 35 (29 base + `bga_filter` + `multicast.inspect` + 4 minrate) + na vap 31 |
| radio | 6 | **6** | `virtual.1.{devname,status,mode}` on both radios |
| bridge | 2 | **2** | the two new bridge ports on the shared VLAN's bridge |
| netconf | 12 | **0** | §5.2 — per-VAP instances deliberately not modeled |
| aaa | 56 | **54** | §5.1 — the `x_iapp_key` pair is not modeled |

## 5. Residuals

1. **aaa `x_iapp_key` pair (56−54).** The official controller writes one
   `aaa.<n>.iapp_key` row per vap — a controller-generated per-WLAN secret
   (`x_iapp_key`, iapp roaming). The `log_level` row is ruled out as the
   56th row: the jar default never emits it (wireless.go §4.1 note). Modeling
   it needs WLAN-secret plumbing (generation + storage + cache, like the
   `users.1` password lane), not a row literal.
2. **netconf per-VAP instances (12−0).** The official controller numbers one
   netconf instance per VAP; the renderer deliberately echoes the FACTORY
   inventory instead (one instance per stored radio, vap-count-invariant —
   `emitNetconfSection`: netconf tree changes restart the net plugin and
   once dropped management connectivity, the two fatal 2026-09-16 pushes;
   the zz gate keeps netconf unmanaged-identical). Per-VAP instances stay
   behind a device-validated apply. For single-vap-per-radio sites the
   shapes coincide, so the bench's current push is unaffected.
3. **acsdfs band gate.** One capture: only the na radio carries the row
   (`base.cfg:35`). Hypothesis: band-gated, not slot-gated. A multi-radio
   capture with a different radio order would settle it.
4. **ng `pureg` and `dtim_period` values.** rust-apctl's lineage emits
   `pureg=0` and `dtim_period=1` on ng vaps at the default 1000-kbps rate
   control; this renderer emits `pureg=1` (jar `b_supported` default,
   PROTOCOL-systemcfg-wireless.md §5 [38..39]) and `dtim_period=3` (jar §5
   follow-ups) — both live-applied and device-confirmed repeatedly. No
   same-firmware capture carries these rows (network-class, subtracted).
   The upstream go-unifi U7LT profile's value file
   (`inform/profile/models/U7LT/vap.json`, in the directory holding the
   byte-identical base.cfg/classes.txt/deltas.json vendored here) does
   carry them: `2g` `pureg=0`, `dtim=1` — a re-implementation's values,
   not a capture. The jar citations stand until a network-bearing capture
   or a 6.8.x controller-jar trace says otherwise. Recorded, not
   remediated. The combination of `pureg=1` with the 1000-kbps CCK
   minrate rows is untested on hardware; the bench check is in
   WLAN-ACCEPTANCE-6.8.2.15592.md §official push closure.
5. **qca_v2 VAP naming.** The bench record's `wifi_caps` carries bit 29
   (rust-apctl's `QcaV2`: `wifi0ap1`-style VAP names), yet the 6.8.2 bench
   device's own tables and all live-applied bytes use `athN`. Which naming a
   multi-vap official push at 6.8.2 uses is unresolved; irrelevant while
   vaps are single per radio and named `athN` live-proven.
6. **minrate intent.** The ng minrate rows are the product-default shape; the
   jar skips them when `minrate_ng_enabled` is off (§5 follow-ups), and the
   official WLAN docs carry the flag on. When per-WLAN rate knobs are
   modeled, these rows become intent-driven and a DISABLED rate control must
   SKIP the rows, not zero them.
7. **qos/macacl rich shapes.** Only the zero-state shapes are rendered. The
   enabled shapes (usergroup limits → `qos.if.*`/`qos.vap.*` rows; MAC filter
   lists and lock-to-AP enforcement → `macacl.<k>.*` rows) land with the admin
   features that drive them.
8. **switch extras.** `port_overrides` names, `switch_vlan_enabled`,
   `jumboframe_enabled` are unmodeled (USW-lane concerns); the capture pins
   the all-disabled AP shape.
9. **Jar re-trace.** The workspace jar (PROTOCOL-mgmt.md §3) predates or
   omits the closure sections (only a plan-driven qos writer in step 7 and a
   mark-based iptables writer in step 9 exist, shapes unrecovered). A
   6.8.x-era controller jar trace remains the follow-up for every enabled
   shape and site-setting interaction the single capture cannot prove.
10. **Bench U7PG2 re-provision.** Every closure row is new drift vs the
    device's applied baseline: the next full provisioning is a one-time
    re-provision whose apply must be observed (the live half of the
    "no unowned sections" contract; WLAN-ACCEPTANCE-6.8.2.15592.md
    §official push closure). Until then the factory-baseline zz
    minimal-diff gates classify the new prefixes as intended-managed
    drift, while the control, channel-intent and live zero-drift zz gates
    FAIL on them and need `render-fixed-sys.txt` / `live-applied-sys.txt`
    re-seeded from the observed re-provision.
11. **Controller-driven resolver rows.** `resolv.host.<n>.name` (the
    device name), `resolv.nameserver.<n>.ip` and `resolv.search` are not
    modeled: `classes.txt` does not classify them, so the capture carries
    no evidence for their shape, which rust-apctl `system.rs:381-393`
    derives from site facts. They land with site DNS/name modeling.

## 6. Out of scope (tracked elsewhere)

U7IW hybrid (3 ports, rear-jack uplink `port_idx` 3 — bridge to the switch
lane), U7EDU/U7IWP (EOL 4.3.28.11361, never ran 6.8.x), ledbar extension
beyond `{U7PG2}` (no Tier-1 evidence for the hardware bit), outdoor site
setting, display-name registry, U6/U7 Wi-Fi-7 and USW lanes.

## 7. Tier-1 model support matrix (parameter level)

The qca956x Tier-1 siblings — U7LT (UAP-AC-Lite), U7MP (UAP-AC-Mesh-Pro),
U7MSH (UAP-AC-Mesh), U7LR (UAP-AC-LR) — run the same 6.8.2.15592 firmware
line as the bench U7PG2 (shown for
U7LT by the vendored capture, assumed for U7MP, U7MSH and U7LR) and are
rendered with its class shape (the official-push closure rows in it are not
yet applied on hardware). Support is **parameter-level**: the only
model-keyed branch is the ledbar block (`ledbarModels`, U7PG2 only);
otherwise a model differs only in record facts, and every such fact flows
from the record the way a live inform supplies it.
Fixtures + table-driven pins: `internal/server/systemcfg/tier1_models_test.go`.

| model | eth ports | antenna gain ng/na (dBi) | echo shape hypothesis | acceptance |
|---|---|---|---|---|
| U7LT | 1 (capture-proven) | 3 / 3 (capture-proven) | builtin (capture-anchored) | fixture-level; live NOT RUN |
| U7MP | 2 (eth0 uplink + eth1) — `if_table` row count is a hypothesis (see Ports) | 8 / 8 | flat `antenna_gain` (hypothesis) | fixture-level; live NOT RUN |
| U7MSH | 1 | 3 / 4 | flat `antenna_gain` (hypothesis) | fixture-level; live NOT RUN |
| U7LR | 1 | 3 / 3 | builtin (U7LT-analog) | fixture-level; live NOT RUN |

Per-fact evidence:

- **Ports** — oddparts/unifi-emu `catalog/model_profiles.json`
  (controller-hardware-DB-derived) and the UniFi AC AP datasheet
  (`https://dl.ubnt.com/datasheets/unifi/UniFi_AC_APs_DS.pdf`, model
  comparison table) agree: Lite/LR/Mesh one GE, Mesh-Pro two. U7LT is
  additionally capture-proven (base.cfg: one `switch.port.1` pair). The
  U7LR port **media** is low-confidence (controller DB says 2.5GbE,
  datasheet GE) but the count is unanimous and media is not a system_cfg
  fact. The `if_table` **row shape** is a separate, unobserved fact:
  when no `ethernet_table` is reported, `switch.port.N` pairs follow the
  distinct `ethN` names in `if_table` (`ethPortNames`), not its
  `num_port` counter — and the only live
  6.8.2.15592 record of a two-port AP, the bench U7PG2 (two physical
  ports per its `port_table`), reports ONE row, `{eth0, num_port 2}`,
  with `has_eth1=false`. The U7MP fixture's two-row `eth0`+`eth1`
  `if_table` is therefore a hypothesis; a live U7MP reporting the bench
  shape renders one `switch.port` pair and no `eth1` rows (pinned by
  `TestTier1BenchShapeIfTable`), which is the resolver's correct output
  for that record. The acceptance template states the U7MP port
  expectation as 1-or-2 for this reason.
- **Antenna gains** — the controller's `deviceModels` registry
  (community extraction of the controller's web-frontend JS, unversioned:
  bmsimp/Unifi-API-Resources, "Unifi Device Models from Controller
  JavaScript.json"), cross-validated on both anchors: registry U7PG2 3/3
  = the bench record's `builtin_ant_gain` 3/3, registry U7LT 3/3 =
  base.cfg `antenna.gain=3`. The rendered `radio.<n>.antenna.gain` row is
  identical under either echo split, so the fixtures pin the output.
- **Echo shape** — which split a live Tier-1 inform reports
  (`builtin_antenna`+`builtin_ant_gain`, as the bench U7PG2 and the U7LT
  fixture model it, vs flat `antenna_gain`) is unobserved and is not
  tied to the physical antenna type; the fixture's flat split for
  U7MP/U7MSH is a modeling choice with output-invariant effect.
- **Caps words** — borrowed from the bench U7PG2 6.8.2.15592 live record
  (no Tier-1 inform capture exists): they carry every official-push gate
  bit (§2). The fixtures carry no txpower, nss or other radio bounds,
  because no rendered row reads them; txpower-intent validation reads the
  live record.

Residuals specific to the matrix: the builtin-vs-flat echo split
(hypothesis — output-invariant), the U7MP `if_table` row shape (the
two-row eth0+eth1 fixture is a hypothesis; the bench two-port U7PG2
reports one row — see Ports), and the U7MP/U7MSH `radio.outdoor` intent
(`outdoorModeSupport: true` in the registry; the row stays the
capture-pinned `disabled` until an outdoor intent is modeled). Live
acceptance for all four models is template-only:
`docs/WLAN-ACCEPTANCE-TIER1-6.8.2.15592.md` (no bench hardware exists).
