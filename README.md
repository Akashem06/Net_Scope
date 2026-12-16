# net_scope

A passive, local-first network monitor. It shows the devices on your own LAN (a
census built from the announcements they broadcast) and where your own machine's
traffic goes (domains, via DNS and TLS SNI). Read-only: no spoofing, no scanning of
other hosts, no reading other people's traffic. See `CLAUDE.md` for the boundary.

## Build and run

```
cargo build
cargo run -p cli -- capture --mock          # replay a sample stream
cargo run -p cli -- capture --mock --count 3
cargo test --workspace
```

Live capture needs Npcap and the Npcap SDK (see `CLAUDE.md`), and lands behind the
`pcap-backend` feature. Until then, `--mock` drives the whole pipeline.
