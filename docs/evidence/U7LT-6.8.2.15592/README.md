# U7LT official-push reference — firmware 6.8.2.15592

Byte-exact vendored copy of the UAP-AC-Lite (`U7LT`) `system_cfg` reference
published in [jacobalberty/go-unifi](https://github.com/jacobalberty/go-unifi)
at commit `56acc4734878fd5ae5d6d1b469dddfc6649f4c35` (MIT License,
Copyright (c) 2026 Jacob Alberty), files
`inform/profile/models/U7LT/{base.cfg,classes.txt,deltas.json}`, unmodified.
The upstream licence text is in [`LICENSE`](LICENSE).
Git blob SHAs (independently verified against the GitHub API):

| file | blob SHA |
|---|---|
| `base.cfg` | `c8a1a342fee245d229201dcfe324f68d9722037e` |
| `classes.txt` | `2d9277e16960a0abf0a1d8b6e745982c25cd4686` |
| `deltas.json` | `382812d3af7b72b5851674af1d333741e8036d67` |

## What the files record

A classification of one provisioned `system_cfg` push **from the official
UniFi Network controller** to a real UAP-AC-Lite at firmware `6.8.2.15592` —
the same firmware line open-unifi's bench U7PG2 runs:

- **`base.cfg`** — the model-class keys (the push subset that does not vary
  with networks), in document order. Per its own header: derived by
  subtraction from one provisioned document; never observed with zero
  networks.
- **`classes.txt`** — the full key-pattern classification (model / network /
  site / tunable; `secret` marks key patterns carrying credentials). Note
  that `netconf.N.*` appears in BOTH the model and the network class.
- **`deltas.json`** — per-section added-row counts for one added both-band
  network on a site that already has one on the same VLAN: wireless 66,
  aaa 56, netconf 12, radio 6, bridge 2.

## Why it is vendored

It is the factory-baseline evidence for the qca956x push-completeness lane.
The official push carries model-class rows open-unifi's renderer does not
emit — `mark.1-3`, `qos.status`, `macacl.status`, `resolv.*`,
`iptables/ip6tables/redirector/ipset/dnsmasq.status`,
`ebtables.add_vlan.status`, the `switch.*` block, and `radio.N.acsdfs` on
the na radio — which satisfies the factory-baseline half of render.go's "no
unowned sections unless the factory baseline and apply behavior are
validated" contract. The live-apply half (on the bench U7PG2) is owed once
the rows are rendered.

## Reading caveats

- The reference is a **classified subtraction, not a full document**: it
  proves the row set and per-section internal order, not the full assembly
  order, and carries no values for network/site/tunable-class keys.
- The absence of `netconf` ath-radio instances in `base.cfg` is a
  **classification artifact, not a render delta**: `netconf.N.*` is also a
  network-class key pattern, so the subtraction removes the ath/bridge
  instances a with-networks push carries.
- Each closed row's presence is proven by this capture at the exact
  firmware; jar-offset citations for those rows remain a recorded follow-up
  against the untracked `tmpwork/` decompilation workspace.
