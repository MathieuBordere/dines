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
| `scenario` (132) | Referrals, glue, CNAME and DNAME, retries, DNSSEC; [imported](../testdata/scenarios/README.md) from Deckard and Unbound |
| `resolve` (22) | QNAME minimisation, dead and unsuitable servers, servers with wrong signatures, several root servers, IP versions, insecure domains, DNAME, alias loops |
| `algorithm` (20) | Every required signature algorithm and digest, both right and wrong; flawed keys and signatures; SHA-1 signatures without the setting for them |
| `proof` (22) | Real and flawed proofs that a domain is unsigned or that a wildcard applies, with NSEC and NSEC3; missing keys |
| `attack` (49) | Spoofed replies, poisoned records, ghost domains, missing or forged signatures, downgrades, NXNSAttack, KeyTrap, costly NSEC3, crowds of silent servers, malformed data |
| `client` (19) | IPv4 and IPv6, UDP and TCP, truncation, EDNS, access list, damaged and unusual questions, special names, configuration, start and stop |
| `format` (3) | Any record type, any name, compressed data |
| `cache` (10) | Lifetimes, missing names, failures, bad signatures, memory limit |
| `rootkey` (5) | Daily log line for an unknown or invalid root key |
| `transport` (17) | Forged packets skipped, random ports and IDs, TCP in pieces, large and signed replies, no leaks |
| `load` (5) | Merging identical questions, silent and slow domains, mixed-up answers, speed |

Cases that depend on how servers are reached also run with name servers on IPv6, as `…-over-IPv6`.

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
3. Every test must pass on both Unbound and Knot Resolver, through adapters that follow the contract (`cmd/reference`). The exceptions, with what the resolver does wrong, are in [`references.go`](../cmd/harness/references.go); at least one of the two must pass. A failure is tried again up to twice, because the references choose servers and ports at random. A resolver under test gets one attempt. Unbound runs in three variants, and one has to pass; the variant without SHA-1 stands for `sha1-signatures no`, because neither reference can switch that while running.
4. Every case outside `scenario` and `attack` must fail on a resolver with a matching deliberate mistake (`internal/faults`). The harness refuses to run if one is missing.
5. A resolver that believes everything and has no limits must fail every attack, and for the reason that the attack is about. Two can't tell: the honest world, and very long names, which only hurt a resolver that asks label by label.

The resolver under test can't cheat by accident or design: it runs as another user, without privileges or a place to write, and can't read the scenarios, the harness or the simulated clock.

## Freezing

- The contract, this plan, the tests, their data and the harness are frozen in the commit with the tag `tests-frozen-2`. `FROZEN.sha256` holds their checksums.
- `./frozen.sh` fails if a frozen file changed, went missing or was added. CI runs it on every push, and also compares the checksums with the tag.
- The harness runs every test unless `-run` selects some, and refuses to start if a scenario is missing.
- If a frozen test looks wrong, work stops until the owner decides. A change needs the owner's approval, a new checksum file and a new tag.
- In the cases, keys, dates, ports, attack data and the addresses of the main names differ in each run, so answers can't be hard-coded. Scenarios are fixed scripts.
- A final comparison against Unbound on real domains runs outside the frozen suite.
