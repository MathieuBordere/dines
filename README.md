# recurse

A recursive, DNSSEC-validating DNS resolver written from scratch in Go, for a home network.

Status: designing the test suite. There is no resolver code yet.

## Rules

- Go standard library only.
- The test suite is written first, then frozen. If a frozen test looks wrong, work stops until the owner decides.

See [docs/TESTPLAN.md](docs/TESTPLAN.md).
