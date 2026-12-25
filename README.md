# recurse

A recursive, DNSSEC-validating DNS resolver written from scratch in Go, for a home network.

Status: writing the test suite. There is no resolver code yet, so `go test .` fails.

## Rules

- Go standard library only.
- The test suite is written first, then frozen. If a frozen test looks wrong, work stops until the owner decides.

See the [test plan](docs/TESTPLAN.md) and the [target environment](docs/ENVIRONMENT.md).

Imported test scenarios keep their own licences, in `testdata/scenarios/deckard/`.
