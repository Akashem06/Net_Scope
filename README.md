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

```
cargo run -p cli -- interfaces                       # find your Wi-Fi / Ethernet adapter
cargo run -p cli -- capture --interface "\Device\NPF_{...}"
cargo run -p cli -- devices --interface "\Device\NPF_{...}" --seconds 60
cargo run -p cli -- flows --interface "\Device\NPF_{...}" --seconds 30
cargo run -p cli -- watch --interface "\Device\NPF_{...}"    # record until Ctrl+C
cargo run -p cli -- trust 1 --name Home              # save devices on your own network
cargo run -p cli -- history --days 7
cargo run -p cli -- capture --file x.pcap --local 192.168.1.30
```

Live capture and replay need Npcap and the Npcap SDK (see `CLAUDE.md`). Each packet prints
with what was parsed from it, ARP, DNS / mDNS, DHCP, SSDP or the TLS SNI hostname.

`watch` stores which sites this machine visits in `data/netscope.db`, kept locally for 30 days.
Other devices are stored only on networks you `trust`. `forget <id>` deletes a network's history.

## Desktop app

```
cd apps/desktop
npm install
npm run tauri dev
```

Live map, devices, traffic and history, on the same `data/netscope.db` as the CLI. Only one of
them records at a time. Demo mode replays the mock stream into `data/demo.db`.

- [Wireshark manuf list](https://www.wireshark.org/download/automated/data/manuf), source of the
  bundled vendor table (`tools/gen_oui.py`)
- [Wireshark sample captures](https://wiki.wireshark.org/SampleCaptures), for `--file`
- RFC 1035 (DNS), RFC 6762 (mDNS), RFC 2131 / 2132 (DHCP), RFC 6066 section 3 (SNI), RFC 826 (ARP)
