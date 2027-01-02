# open-unifi

A self-contained UniFi control plane for UniFi devices — currently the
UAP-AC-Pro-Gen2 (`U7PG2`), built to grow to further device classes: an
inform/adoption protocol server, admin REST API + web console, Prometheus
metrics, and a Terraform provider. Wire behavior is reverse-engineered
byte-for-byte from the official controller's bytecode.

## Language

### Protocol

**Inform**: the encrypted HTTP POST a device sends the controller to report
state and fetch its next instruction. One of the inform `_type`s is a
heartbeat; not every inform is.
_Avoid_: heartbeat (that names one inform type), poll.

**Adoption**: the handshake that moves a pending candidate to an adopted
device — a `mgmt_cfg` push carrying a fresh per-device key, applied by the
device on its next inform.
_Avoid_: onboarding, enrollment.

**Pending candidate**: an unadopted device the controller has heard (via
inform or discovery) but not adopted.
_Avoid_: unknown device, orphan.

**Key rotation**: replacing a device's per-device key (`x_authkey`) during
adoption. The factory default key never survives adoption.
_Avoid_: re-key, rekeying.

**Factory default key**: the pre-adoption shared key every factory device
uses (MD5 of "ubnt").
_Avoid_: default authkey.

**cfgversion**: the version stamp of the config a device runs. An inform
whose cfgversion matches gets a noop; a mismatch gets full provisioning.

**Drift**: the state where the config a device reports running no longer
matches the config the controller intends.

**Full provisioning**: the `setparam` response that carries cfgversion,
system_cfg, blocked_sta, and mgmt_cfg together.
_Avoid_: config push (ambiguous — adoption also pushes config).

**Noop interval**: the seconds-to-next-inform the controller returns when
nothing is pending. Chosen by the jar-cited scheduling formula, not a
constant.
_Avoid_: poll interval.

**Discovery**: the UDP :10001 announce protocol devices broadcast and the
controller listens to.

### Wireless provisioning

**WLAN**: a managed wireless network config (name, SSID, security,
passphrase, VLAN, enabled).
_Avoid_: vap (that is the per-radio instance emitted into system_cfg),
network.

**Wireless envelope**: the per-device admin-owned WLAN list on a device record
(`device_wlans` in Extra, API shape `{"wlans": [...]}`), replaced wholesale per device.
_Avoid_: wireless config (too vague).

**Drift settle**: the confirmation flow that watches a pushed WLAN until the
device's vap_table proves it running, keeping the last-known-good WLANs
intact while waiting.
_Avoid_: WLAN sync.

**Delivery retry**: the bounded attempt bookkeeping for a WLAN push the
device has not yet confirmed.
_Avoid_: retransmit (nothing is resent at the transport level).

**WLAN delivery state**: the controller's typed record of one device's
in-flight WLAN push — the drift baseline, the pending and last-applied WLANs
with their placements, the attempt count, and the watchdog counters. Drift
settle and Delivery retry are the operations on it.
_Avoid_: wlan_cfg (that names a key prefix), delivery bookkeeping.

**Vap evidence**: the reading of the vap_table a device reports, in three
states — unknown (no table reported), running, or not running — queried by
SSID or by planned vap devname. A missing or empty table is unknown, never
regression; an empty table that is reported counts only as proof that a
removed WLAN is gone (Drift settle with no enabled WLAN left).
_Avoid_: vap status, runtime state.

### Trust policy

**Controller-owned keys**: record fields only controller code writes (the
wlan_cfg_* bookkeeping and client-session family). Record absorption preserves
a prior value verbatim and removes a device-supplied copy when no prior value
exists; a fresh or swept record cannot be seeded by an inform body. This class
remains distinct from admin-owned rows because its legitimate writers and
factory-reset sweep lifecycle differ.
_Avoid_: protected fields.

**Device-refreshable caps**: record fields only the device can supply
(radio_table, wifi_caps, wifi_caps2, fw_caps, fw3_caps, if_table,
ethernet_table, uplink, has_eth1) —
preserved across sparse heartbeats, refreshable by a full inform.
_Avoid_: device attributes.

**Admin-owned rows**: record fields only an admin can set or change
(system_cfg_extra_lines, mgmt_dev, anonymous ids, the per-device ssh
password and its ssh_sha512/md5 caches — the caches hold the LAST password
hash the controller pushed for that device, so an unset render reuses the
row verbatim, byte-stable). A device can neither write nor introduce any of
them. The raw Extra twin of the typed `factory_reset_in_flight` marker is
admin-owned and cannot be introduced by an inform.

**In-flight factory reset**: the durable second phase after an admin reset
arm is emitted as `setdefault`. The first response preserves assigned keys,
key-confirmation state, cfgversions, and WLAN delivery state. Admin arming
requires a non-pending device with a non-factory assigned key and prior
encrypted key confirmation. Only a key-confirmed in-flight reset followed by
an encrypted factory-key status inform confirms reset and retires old keys plus
reset-swept controller bookkeeping. A legacy unconfirmed in-flight record must
first retry with its assigned key over the encrypted lane. Plaintext claims
never establish confirmation; they may emit/retry reset only for an already
confirmed matching assignment. Repeated assigned-key informs re-emit setdefault
until confirmation. This is at-least-once protocol delivery, not physical-reset
attestation or crash-proof exactly-once behavior; do not silently expire the
marker or its retry keys. A legacy unconfirmed in-flight device that has
physically reset and lost its assigned key has no safe automatic in-band
recovery; it requires operator-assisted identity/reset reconciliation, not
clearing the marker or retiring its saved keys based on the factory key.

**Record absorption**: the single merge that folds a decoded inform body
into a device record under the trust policy — the only way device data
enters the record.
_Avoid_: absorb inform, device merge, field sync.

### Clients and history

**Client session**: one AP's record of a client, derived from the station
table in a full inform (present → connected, absent → disconnected). It is a
controller-owned key and says nothing about other APs.
_Avoid_: client record (a session is per AP).

**Client event**: a UniFi-style fact about a client derived from session
transitions — connected, disconnected, roamed, or changed radio
(`EVT_WU_Connected` / `Disconnected` / `Roam` / `RoamRadio`). Always logged;
persisted only with client history on.
_Avoid_: alert, audit entry.

**Roam**: a client moving from one AP to another. No AP reports it directly:
it is a disconnect on the old AP correlated with a connect on the new one, in
either order, inside the disconnect grace window.
_Avoid_: handoff.

**Assignment history**: the ordered intervals a client spent on each AP,
folded from its client events. Exists only with client history on.
_Avoid_: client history (that names the whole opt-in feature).

**Client history**: the opt-in persisted client event log
(`client-events.jsonl`, `--client-history`). Off by default because per-client
location history is personal data.

### Admin surface

**Admin intent**: an admin's desired change to a device record — one save
that validates the change, applies it inside the device's RMW cycle, mints
cfgversion on effective change, and projects the read view.
_Avoid_: patch (that is the REST request shape), mutation, device update.

### Decision modules (the inform path)

**Adoption engine**: the single decider for every decoded inform — adoption,
drift settle, delivery retry, full provisioning, or noop — given the device
state. Transport and crypto sit outside it.
_Avoid_: inform handler (that is the transport adapter), state machine,
dispatcher.

**Inform codec**: the module that turns an inform body into a decoded
inform and an outcome into response bytes — framing, crypto, and
compression live behind it. The JSON payload (noop, setparam, reboot,
setdefault) is assembled by the transport adapter; the codec seals
already-built bytes.
_Avoid_: crypto layer (that names a byte-exactness scope, not the module),
packet parser.

**system_cfg renderer**: the pure producer of config text from a device,
the WLANs, and site facts. It reads nothing else and mutates nothing.
_Avoid_: builder, emitter.

**Site facts**: the controller-level inputs a render needs: controller URL
and the current WLANs. Per-device admin intent — regulatory country code,
SSH public keys (ordered authorized_keys lines), and SSH password — lives
on the device record and is merged into system_cfg for that AP only.
_Avoid_: site-settings record, flag-sourced device intent.

**Provisioning plan**: the single value computed from a device and the
wireless envelope that carries the drift hash, the vap placements, and the
wireless rows for system_cfg together.
_Avoid_: wlan plan, envelope hash, render plan.

## Agents

CI commands and the `check` vs `lint` split: [`AGENTS.md`](AGENTS.md).

## Commits

Scope commits by the package they change: `adminapi` (the REST surface),
`app` (the Backend), `adoption` (engine decisions), `server` (transport),
`acceptance` (live-round records) — so `git log --grep` works. Feature-word
scopes (`admin`, `wireless`, `led`, `radio`) are drift; do not add new ones.
