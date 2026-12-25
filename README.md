<h1><img src="docs/logo.svg" alt="dines" width="264"></h1>

A recursive, DNSSEC-validating DNS resolver written from scratch, for a home network.

**Status:** the test suite is finished and frozen. There is no resolver yet, and its language is still open.

## Rules

- The resolver uses only the standard library of its language.
- The tests were written first and are frozen, so the resolver has to fit the tests and not the other way around. If a frozen test looks wrong, work stops until the owner decides.

## Documents

| | |
|---|---|
| [Contract](docs/CONTRACT.md) | What the resolver must do, and how the tests start and configure it |
| [Test plan](docs/TESTPLAN.md) | What is tested, how the tests themselves are checked, and what is frozen |
| [Environment](docs/ENVIRONMENT.md) | Where the resolver will run |
| [Scenarios](testdata/scenarios/README.md) | Where the imported tests come from, and which were left out |

## Running the tests

This needs Docker and Go. The tests run in containers without a network, against a simulated internet.

```sh
./test.sh -resolver PROGRAM              # test a resolver
./test.sh -resolver PROGRAM -run cache/  # only some tests, by regular expression
./test.sh                                # check the tests on Unbound and Knot Resolver
./test.sh -faults                        # check that the tests catch deliberate mistakes
./frozen.sh                              # check that nothing frozen has changed
```

Add `-v` for the details of failures. `PROGRAM` is a statically linked Linux program for the processor of the Docker host, in any language. The full suite takes about 7 minutes on the two reference resolvers.

## Layout

| Path | Contents | Frozen |
|---|---|---|
| `internal/dnstest` | The tests, the simulated internet and a small DNS library for them | Yes |
| `internal/faults` | The list of deliberate mistakes | Yes |
| `cmd/harness` | Runs the tests inside a container | Yes |
| `cmd/reference` | Makes Unbound and Knot Resolver follow the contract | Yes |
| `docker` | The container image, and the program that simulates the calendar | Yes |
| `testdata/scenarios` | Tests from Deckard and Unbound | Yes |
| `docs` | The documents above; the contract and the test plan are frozen | Partly |

## Licences

Imported scenarios keep their own licences, next to the files in `testdata/scenarios`.
