<h1><img src="docs/logo.svg" alt="dines" width="264"></h1>

An attempt at a formally verified DNS resolver: recursive, DNSSEC-validating, written from scratch, for a home network.

The aim is a machine-checked proof that the program keeps its main rules. For example, it never crashes on a packet, never returns expired data, and only calls an answer secure if the chain of signatures is complete and valid. The [plan](docs/PLAN.md) lists what is proven for each part.

The language is [Rattle](https://github.com/anthropics/rattle), which looks like Rust and has proofs down to the program's bytes. Its proofs are checked by AnTT.

**Status:** the test suite is finished and frozen. The [trial](trial/README.md) of Rattle succeeded, so the [resolver](resolver/README.md) is being written in it. The program is complete and serves clients. It passes all 304 frozen tests. Each part is proven, and so is a [theorem](docs/THEOREM.md) that joins them, up to the loop around the sockets. See [what isn't proven](#what-isnt-proven).

## Rules

- Proofs show that the program follows its written rules, not that the rules are right. So the owner approves the rules, and the tests check them independently.
- The resolver uses only the standard library of its language.
- The tests were written first and are frozen, so the resolver has to fit the tests and not the other way around. If a frozen test looks wrong, work stops until the owner decides.

## What isn't proven

What the [theorem](docs/THEOREM.md) says is proven, without axioms, for any series of events. This is the whole list of what it leaves out or assumes. Tests can find mistakes there, but never show that there are none.

**The loop around the sockets.** These about 1,000 lines in [`resolver/resolver`](resolver/resolver/src) are only tested, by the frozen tests and `resolvertest`. A mistake there could send a reply to the wrong client, whatever the theorem says. A second theorem is planned. Not proven is that the loop:

- passes on each packet as it came, with its true sender and the time of the clocks
- sends what `serve` returns, unchanged and to where that says
- gives each query a socket of its own, a random port and a new random number for its ID (N3)
- calls `next` in time, on which the 13 seconds for a reply depend (R8). It is proven that `next` runs out of work, as long as the clock stands still, and that `next_timer` gives the right time for the next call.
- writes each warning to the log (O2, O3)
- starts and stops cleanly, and never panics, which would end the program

**What the proofs assume.** If one of these is wrong, so may be all the rest:

| Assumed | Why | Tested |
|---|---|---|
| The [rules](docs/RULES.md) and their formal version say what the RFCs mean | A proof can't compare with prose | The frozen tests, which know nothing of the rules |
| Nobody can forge signatures, or find two inputs with the same hash | Nobody can prove that yet | Can't be |
| The formulas for curves add points, and the constants of the curves are right | Taken from the literature | `cryptotest`, and Project Wycheproof |
| Trust anchors, names and other text of the configuration mean what we read | Only the type and class of an anchor is proven. Rattle's library promises little about text. | `configtest`, and the frozen tests |
| The clocks are right | The program has no others | No. The frozen tests only cover jumps of the calendar. |
| Rattle: its checker, compiler, library, and models of Linux and the processor, with the holes in its `docs/THREAT_MODEL.md` | It can't prove itself | The frozen tests run the real program |
| Linux and the hardware do what those models say | | The same |

**What the theorem doesn't say.** The code should do this, but the proofs allow it not to:

| Not proven | Why | Tested |
|---|---|---|
| An answer that exists is found, and valid data is never called bogus. SERVFAIL is always allowed. | It depends on servers, and would need a proof of the whole search | Frozen tests, `lookuptest` |
| An insecure answer is what its zone has | Nobody can know without signatures | Frozen tests |
| The cache only gets what a server may say about its own zone (R2 to R4). What a reply says is proven, but not that only this is remembered. For signed zones, the signatures protect answers anyway. | Not tried | Frozen attack tests, `lookuptest` |
| Servers only see more of a name after they showed that it lies in their zone (R7) | Not tried. How much each step shows is proven. | Frozen tests, `lookuptest` |
| Data from the cache hasn't expired, and has the right TTL (C1 to C5). The cache is proven to keep to that for the time that it is given, but not that `lookup` gives it the time of the question. | The contracts between the two don't mention time | Frozen tests, `lookuptest` |
| All parts of an answer from the cache are valid at the same moment (C6) | The same | No |
| A question has one budget. The theorem says that it is at most 60 signatures. That it never grows is proven for each step, and that each check costs one in `Checker`. That there is no way around it, and the 300 hashes, can be read in the code. | The state that the theorem sees has only the 60 checks | Frozen tests, such as KeyTrap, and `dnssectest` |
| A reply that fits is sent whole. TC, or SERVFAIL over TCP, is always allowed. | Would make the contract much longer | Frozen tests, `resolvertest` |
| Each connection gets its turn, so a question over TCP may wait before its 13 seconds start | Depends on the loop | `resolvertest` |
| The first check of the root keys begins soon, and the root itself sent the keys that a warning is about. It is proven that the cache of the server holds them as failed then. | Depends on the loop, and on servers | Frozen tests |
| Data ends with the signatures of its zone's keys. It does end with its own. | No RFC asks for it | No |
| Signatures that a client gets are valid | They are passed on, and the client checks them itself | No |
| Each socket of a finished query is closed, and no other. Only for a packet over UDP that fits no query it is proven that none closes. | Not tried | `lookuptest` |
| How fast it is | Rattle has no proofs about time | Frozen load tests |
| It has enough memory. The cache's limit is proven, without what the allocator adds. If memory or stack run out, the program ends. | Rattle doesn't model it | Frozen tests measure it |
| Reading a configuration ends, a right one is accepted, and a wrong one stops the program with the right message. It is proven that reading never panics, and what an accepted one means. | Rattle's library doesn't promise that its reader for addresses ends. The rest wasn't tried. | `configtest`, and the frozen tests |

The lists in the [resolver's README](resolver/README.md) have more detail on each part.

## Documents

| | |
|---|---|
| [Plan](docs/PLAN.md) | The design, what will be proven, and in which order |
| [Theorem](docs/THEOREM.md) | What is proven about the whole program, and what that assumes |
| [Contract](docs/CONTRACT.md) | What the resolver must do, and how the tests start and configure it |
| [Rules](docs/RULES.md) | What the proofs will guarantee, in plain language. A draft, of which the decisions are approved |
| [Test plan](docs/TESTPLAN.md) | What is tested, how the tests themselves are checked, and what is frozen |
| [Environment](docs/ENVIRONMENT.md) | Where the resolver will run |
| [Scenarios](testdata/scenarios/README.md) | Where the imported tests come from, and which were left out |

## Running the tests

This needs Docker and Go, because the test suite is written in Go. The resolver can be in any language. The tests run in containers without a network, against a simulated internet.

```sh
./test.sh -resolver PROGRAM              # test a resolver
./test.sh -resolver PROGRAM -run cache/  # only some tests, by regular expression
./test.sh                                # check the tests on Unbound and Knot Resolver
./test.sh -faults                        # check that the tests catch deliberate mistakes
./frozen.sh                              # check that nothing frozen has changed
```

Add `-v` for the details of failures. `PROGRAM` is a statically linked Linux program for the processor of the Docker host. The full suite takes about 7 minutes on the two reference resolvers.

## Layout

| Path | Contents | Frozen |
|---|---|---|
| `internal/dnstest` | The tests, the simulated internet and a small DNS library for them | Yes |
| `internal/faults` | The list of deliberate mistakes | Yes |
| `cmd/harness` | Runs the tests inside a container | Yes |
| `cmd/reference` | Makes Unbound and Knot Resolver follow the contract | Yes |
| `docker` | The container image, and the program that simulates the calendar | Yes |
| `testdata/scenarios` | Tests from Deckard and Unbound | Yes |
| `resolver` | The resolver itself | No |
| `trial` | Drafts that try out Rattle | No |
| `review` | Lets another AI review commits | No |
| `docs` | The documents above; the contract and the test plan are frozen | Partly |

## Licences

Imported scenarios keep their own licences, next to the files in `testdata/scenarios`.
