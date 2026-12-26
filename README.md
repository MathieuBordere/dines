<h1><img src="docs/logo.svg" alt="dines" width="264"></h1>

An attempt at a formally verified DNS resolver: recursive, DNSSEC-validating, written from scratch, for a home network.

The aim is a machine-checked proof that the program keeps its main rules. For example, it never crashes on a packet, never returns expired data, and only calls an answer secure if the chain of signatures is complete and valid. The [plan](docs/PLAN.md) lists what will be proven for each part, and what won't.

The language is [Rattle](https://github.com/anthropics/rattle), which looks like Rust and has proofs down to the program's bytes. Its proofs are checked by AnTT.

**Status:** the test suite is finished and frozen. The [trial](trial/README.md) of Rattle succeeded, so the [resolver](resolver/README.md) is being written in it. The program is complete and serves clients. It passes all 304 frozen tests.

## Rules

- Proofs show that the program follows its written rules, not that the rules are right. So the owner approves the rules, and the tests check them independently.
- The resolver uses only the standard library of its language.
- The tests were written first and are frozen, so the resolver has to fit the tests and not the other way around. If a frozen test looks wrong, work stops until the owner decides.

## Documents

| | |
|---|---|
| [Plan](docs/PLAN.md) | The design, what will be proven, and in which order |
| [Theorem](docs/THEOREM.md) | What will be proven about the whole program, and what that assumes. A draft |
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
