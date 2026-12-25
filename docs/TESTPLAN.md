# Test plan

## Approach

Tests treat the resolver as a black box: a client query goes in, simulated name servers answer, and the reply and the outgoing queries are checked. No test touches the internet. Only the socket tests wait for real time to pass.

The network and the configuration are injected through the small public API in `resolver.go`, which is frozen together with the tests. Time needs no injection: the other tests run in a `testing/synctest` bubble, where the standard clock is simulated.

## Layers

| Layer | Checks | Source |
|---|---|---|
| Root keys (written) | Daily log record for an unknown or invalid root key | Own |
| Wire format | Parsing and packing, name compression, truncated and looping input, fuzzing | RFC examples, Unbound unit tests |
| Scenarios (written, 173) | Referrals, glue, CNAME/DNAME, lame servers, retries, QNAME minimisation, DNSSEC | Deckard and Unbound `.rpl` files, own |
| Cache | TTL countdown and limits, negative answers, serving stale answers, size limit | Unbound, PowerDNS, RFC 2308, RFC 8767 |
| Hostile servers (written) | 35 attacks: spoofed replies, poisoned records, ghost domains, missing or forged signatures, NXNSAttack, KeyTrap, costly NSEC3, silent and broken servers | Own, after published attacks |
| Network transport (written) | Forged packets skipped, random source ports, TCP framing, deadlines, no leaks; on loopback sockets | Own |
| Server | UDP and TCP on real loopback sockets, truncation, EDNS, access list, malformed clients, shutdown | PowerDNS |
| Load | Race detector, many clients, identical queries merged, bounded memory and goroutines | Own |

## In scope

- IPv4 and IPv6, UDP and TCP, EDNS(0)
- DNSSEC validation with NSEC and NSEC3; RSA, ECDSA and Ed25519 signatures, and DSA only when switched on
- LAN-only access and special-use names such as `localhost`

## Out of scope

- Hosting zones, zone transfers, DNS64, client subnet, response policy zones
- DoT, DoH and DoQ
- Automatic trust anchor rollover: a new root key needs a config change, and is logged every day until then
- GOST and Ed448 signatures, which are treated as unsupported

Imported scenarios that depend on these are left out. The [overview](../testdata/scenarios/README.md) lists each one with its reason.

## Checking the tests

A wrong test is expensive once frozen, so before freezing:

1. Imported scenarios stay byte-for-byte identical to the originals, with licence notices.
2. The scenario runner has its own tests, including scenarios that must fail.
3. A resolver that believes everything and has no limits must fail every attack. Two can't tell: the honest world, and very long names, which only hurt a resolver that asks label by label.
4. Unbound or Knot Resolver must pass every scenario and attack through our runner: `internal/dnstest/crosscheck/run.sh` (needs Docker).

## Where the references fail an attack

Each attack passes on Unbound or Knot Resolver, and our resolver must pass them all.

| Attack | Fails on | Why |
|---|---|---|
| Reply with another ID, silent servers | Unbound | No answer within 30 seconds; we require one within 15 |
| Malformed replies | Unbound | The same, and it may answer NOERROR instead of SERVFAIL to a 3-byte address |
| Signed by a child for its parent | Knot | Says SERVFAIL, but includes the forged record |
| Name servers inside the home network | Knot | Queries private addresses; we refuse unless `AllowPrivateServers` is set |

## Freezing

- Tests, test data and runner get a commit, a tag and a checksum file.
- CI fails if a checksum changes or a test is skipped.
- Randomised tests generate new zone names and data each run, so answers can't be hard-coded.
- A final comparison against Unbound on real domains runs outside the frozen suite.
