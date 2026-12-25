# Test plan

## Approach

Tests treat the resolver as a black box: a client query goes in, simulated name servers answer, and the reply and the outgoing queries are checked. No test touches the internet or waits for real time to pass.

Three things are injected through a small public API, which is frozen together with the tests: the network, the clock and the configuration (root servers, trust anchors, limits).

## Layers

| Layer | Checks | Source |
|---|---|---|
| Wire format | Parsing and packing, name compression, truncated and looping input, fuzzing | RFC examples, Unbound unit tests |
| Scenarios | Referrals, glue, CNAME/DNAME, lame servers, retries, QNAME minimisation, DNSSEC | Deckard `.rpl` files, plus selected Unbound ones |
| Cache | TTL countdown and limits, negative answers, serving stale answers, size limit | Unbound, PowerDNS, RFC 2308, RFC 8767 |
| Hostile servers | Spoofed replies, out-of-zone records, ghost domains, NXNSAttack, KeyTrap, costly NSEC3 | Unbound, published CVEs |
| Server | UDP and TCP on real loopback sockets, truncation, EDNS, access list, malformed clients, shutdown | PowerDNS |
| Load | Race detector, many clients, identical queries merged, bounded memory and goroutines | Own |

## In scope

- IPv4 and IPv6, UDP and TCP, EDNS(0)
- DNSSEC validation with NSEC and NSEC3; RSA, ECDSA and Ed25519 signatures
- LAN-only access and special-use names such as `localhost`

## Out of scope

- Hosting zones, zone transfers, DNS64, client subnet, response policy zones
- DoT, DoH and DoQ
- Automatic trust anchor rollover: a new root key needs a config change
- DSA, GOST and Ed448 signatures, which are treated as unsupported

Imported scenarios that depend on these are left out, and each one is listed with its reason.

## Checking the tests

A wrong test is expensive once frozen, so before freezing:

1. Imported scenarios stay byte-for-byte identical to the originals, with licence notices.
2. The scenario runner has its own tests, including scenarios that must fail.
3. Deliberately broken stub resolvers must be caught.
4. Our own scenarios are compared with a real Unbound.

## Freezing

- Tests, test data and runner get a commit, a tag and a checksum file.
- CI fails if a checksum changes or a test is skipped.
- Randomised tests generate new zone names and data each run, so answers can't be hard-coded.
- A final comparison against Unbound on real domains runs outside the frozen suite.
