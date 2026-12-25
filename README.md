# recurse

A recursive, DNSSEC-validating DNS resolver written from scratch, for a home network.

Status: writing the test suite. There is no resolver yet, and its language is still open.

## Rules

- The resolver uses only the standard library of its language.
- The test suite is written first, then frozen. If a frozen test looks wrong, work stops until the owner decides.

See what [the resolver must be](docs/CONTRACT.md), the [test plan](docs/TESTPLAN.md) and the [target environment](docs/ENVIRONMENT.md).

Imported test scenarios keep their own licences, in `testdata/scenarios/deckard/`.
