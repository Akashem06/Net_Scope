# CLAUDE.md - net_scope (passive LAN monitor)

A local-first tool that shows what is on your own network and what your own machine
talks to. Two jobs: a device census (who is connected) and a personal traffic
auditor (where your own traffic goes). Part of AKSuite, mirrors `financial_dashboard`.

## The boundary (do not violate)

net_scope is passive and legal to run anywhere you take your laptop. Every feature
stays inside this line:

1. **Capture is read-only.** Never inject, never reply, never modify traffic.
2. **No ARP or DNS spoofing, ever.** No becoming the gateway, no redirecting other
   hosts. These are the attacks we deliberately left out.
3. **No active scanning of other hosts.** Do not send probes to other devices. Live
   discovery is limited to broadcast and multicast that devices already announce.
4. **Full content only for devices we own**, and only via a proxy the user opted into
   on that device. Not in scope for v1, and never without the user installing the CA
   on their own device.

What that leaves, and what the tool does: this machine's own traffic (metadata, plus
DNS and TLS SNI hostnames) and the LAN's broadcast census (device identity, not their
traffic). We cannot read other devices' traffic. That is the point, not a limitation.

## Architecture

```
packet source (trait)  ->  parse  ->  state (devices, flows)  ->  clients
  - PcapSource (live)                                              - desktop UI (Tauri + Svelte)
  - MockSource (dev)                                               - CLI
                                                                   - SQLite history
                                                                   - .pcap export -> Wireshark
                                                                   - SVG network diagram (design-system)
```

- **The capture engine is the product.** Clients are thin. No capture logic in the frontend.
- **Sources are swappable behind `PacketSource`.** Mock for dev and tests, pcap for live.
  Nothing downstream knows which backend produced a packet.

## Workspace layout

```
crates/core/   model (CapturedPacket, Observation, Device, Flow), PacketSource, parse/, state/ (NetState), history/ (SQLite), recorder (shared capture loop + lock)
crates/cli/    `netscope` binary: capture, devices, flows, watch, history, networks, trust, forget
tools/         gen_oui.py, regenerates the bundled MAC vendor table
apps/desktop/  Tauri v2 + SvelteKit 3 (static adapter) + TypeScript, src-tauri/ is the Rust backend
data/          local capture history and .pcap files - gitignored
```

## Stack

Rust (stable, edition 2021). Live capture and .pcap replay via `pcap` (Npcap on Windows)
behind the `pcap-backend` feature, `etherparse` for Ethernet / ARP / IP / TCP / UDP slicing,
`rusqlite` (bundled) for history. Application-layer parsers (DNS / mDNS, DHCP, SSDP, TLS
SNI) are hand-rolled in `crates/core/src/parse/` on a bounds-checked `Reader`, as a
learning choice, with proptest checks that hostile bytes never panic. Desktop is Tauri + SvelteKit,
styled from the AKSuite design-system tokens, same as `financial_dashboard`.

## History and privacy

`netscope watch` records to `data/netscope.db` (gitignored, local only). Networks are told
apart by the router's MAC. Entries expire after 30 days, and other people's devices are
stored only on networks the user marked with `netscope trust`. Keep both rules in every client.
Clients record through `Recorder`, which holds `data/netscope.db.lock`, so only one records at a time.

## Platform note

Capture needs **Npcap + the Npcap SDK** installed (SDK path in `.cargo/config.toml`),
and an elevated terminal if Npcap was installed in admin-only mode. Build natively on
Windows, not WSL: WSL2's NAT hides the real LAN, which is the whole thing we want to see.
The CLI enables `pcap-backend` by default. Build with `--no-default-features` on a machine
without Npcap, and `netscope capture --mock` still exercises the pipeline.

## Commands

- `cargo test --workspace` green before any phase is reported done.
- `cargo clippy --workspace -- -D warnings` clean.
- `cargo fmt --all`.
- Desktop, from `apps/desktop`: `npm run check`, then `npm run tauri dev` to run it. The demo
  writes `data/demo.db`, never the real history.

## Owner context

Owner is an embedded firmware engineer (Rust/C), precise, skip beginner Rust notes.
He is using this project to learn **network security fundamentals** (capture, DNS,
TLS, traffic analysis): when a security concept drives a design choice, explain it
briefly rather than deciding silently.
