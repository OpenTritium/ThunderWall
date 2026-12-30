# PCAP Regression Corpus

Planned Phase 0+ deterministic offline fixtures (do not commit sensitive live captures; `.pcap`/`.pcapng` are gitignored by default unless synthesized in tests):

- `benign/` — Normal HTTP/1.1, TLS 1.2/1.3 (including post-quantum oversized ClientHello), DNS, SSH.
- `evasion/` — Low-TTL / bad-checksum desync decoys, overlapping TCP segments, >32KB padding truncation, port-53 non-DNS encrypted traffic, HTTP Keep-Alive request #2 smuggling.
- `malformed/` — Tiny fragments, nested VLAN/IPv6 extension headers, truncated handshakes.
- `dns-tunnel/` — High-label-length TXT/NULL queries and slow high-cardinality subdomain streams.
