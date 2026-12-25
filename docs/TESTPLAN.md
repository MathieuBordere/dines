# Test plan

## Approach

The resolver is a black box: a Linux program in any language that follows the [contract](CONTRACT.md). The harness runs it in a container without a network, plays all name servers of a small internet on real sockets, and checks its answers, its own queries and its log. The harness is written in Go and shares no code with the resolver.

```
./test.sh                           # check the tests on Unbound and Knot Resolver
./test.sh -faults                   # check that the tests catch deliberate mistakes
./test.sh -resolver ./my-resolver   # test a resolver
```

Add `-run REGEXP` to select tests and `-v` for details, including every query that was sent. Tests need Docker, and a resolver built for the processor of the Docker host.

## Tests

| Group | Checks |
|---|---|
| `scenario` (164) | Referrals, glue, CNAME and DNAME, lame servers, retries, QNAME minimisation, DNSSEC; [imported](../testdata/scenarios/README.md) from Deckard and Unbound |
| `attack` (35) | Spoofed replies, poisoned records, ghost domains, missing or forged signatures, NXNSAttack, KeyTrap, costly NSEC3, silent and broken servers |
| `proof` (12) | Real and flawed proofs that a domain is unsigned, with NSEC and NSEC3; missing keys |
| `client` (17) | UDP and TCP, truncation, EDNS, access list, damaged and unusual questions, special names, configuration, start and stop |
| `format` (3) | Any record type, any name, compressed data |
| `cache` (10) | Lifetimes, missing names, failures, bad signatures, memory limit |
| `rootkey` (4) | Daily log line for an unknown or invalid root key |
| `transport` (7) | Forged packets skipped, random source ports, TCP in pieces, large replies, no leaks |
| `load` (4) | Merging identical questions, slow domains, mixed-up answers, speed |

## In scope

- IPv4 and IPv6, UDP and TCP, EDNS(0)
- DNSSEC validation with NSEC and NSEC3; RSA, ECDSA and Ed25519 signatures
- LAN-only access and special-use names such as `localhost`

## Out of scope

- Hosting zones, zone transfers, DNS64, client subnet, response policy zones
- DoT, DoH and DoQ
- Serving expired answers when servers are down
- Automatic trust anchor rollover: a new root key needs a config change, and is logged every day until then
- DSA, GOST and Ed448 signatures, which are treated as unsupported

Imported scenarios that depend on these are left out. The [overview](../testdata/scenarios/README.md) lists each one with its reason.

## Checking the tests

A wrong test is expensive once frozen, so before freezing:

1. Imported scenarios stay byte-for-byte identical to the originals, with licence notices.
2. The harness library has its own tests: `go test ./internal/...`.
3. Every test must pass on Unbound or Knot Resolver, through adapters that follow the contract (`cmd/reference`).
4. Every `proof`, `client`, `format`, `cache`, `rootkey`, `transport` and `load` case must fail on a resolver with a matching mistake, either deliberate (`internal/faults`) or made by one of the references.
5. A resolver that believes everything and has no limits must fail every attack. Two can't tell: the honest world, and very long names, which only hurt a resolver that asks label by label.

## Where the references fail

Our resolver must pass all of these. For scenarios, see their [overview](../testdata/scenarios/README.md).

| Case | Fails on | Why |
|---|---|---|
| `attack/reply-with-another-ID`, `attack/silent-servers`, `attack/one-silent-server-of-two`, `transport/broken-TCP-replies…`, `transport/unanswered-queries…` | Unbound | No answer within 15 seconds; `one-silent-server…` passes in some runs |
| `attack/malformed-replies` | Unbound | The same, and it may answer NOERROR to a 3-byte address |
| `attack/endless-referrals` | Unbound with default settings | Follows them for 120 queries, we allow 80 |
| `cache/signatures-limit-the-lifetime` | Unbound | Returns a TTL that outlives the signature |
| `attack/signed-by-a-child-for-its-parent` | Knot | Says SERVFAIL, but includes the forged record |
| `attack/name-servers-inside-the-home-network` | Knot | Queries private addresses |
| `client/EDNS…` | Knot | Ignores the EDNS version |
| `client/bad-questions…` | Knot | Answers NOTIFY and UPDATE like a query |
| `client/strangers…`, `client/a-list-of-clients…` | Knot | Our adapter's access rules have no effect; not investigated |
| `cache/TTL-0…`, `cache/missing-names-are-remembered-for-the-SOA-minimum` | Knot | Keeps both for longer |
| `cache/a-dead-zone…` | Knot | Asks again for every question |
| `transport/forgeries…` | Knot | Gives up after a packet with a cut-off header |
| `scenario/dsa_unsigned` | Knot | Rejects the domain instead of treating it as unsigned |
| `rootkey/an-unreachable-root…` | Knot | Does not recover in time |

## Freezing

- Tests, test data and harness get a commit, a tag and a checksum file.
- CI fails if a checksum changes or a test is skipped.
- Keys and random data differ in each run, so answers can't be hard-coded.
- A final comparison against Unbound on real domains runs outside the frozen suite.
