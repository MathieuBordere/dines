# Working on dines

Read [README.md](README.md) first, then the [plan](docs/PLAN.md). [trial/README.md](trial/README.md) says how far the trial of Rattle is.

## Ground rules

- **Never edit, skip or special-case a frozen file.** If a frozen test looks wrong, stop and ask the owner. A change needs their approval, a new checksum file and a new tag. Run `./frozen.sh` before each commit.
- **The resolver only uses the standard library** of its language.
- **The owner approves the rules** in [docs/RULES.md](docs/RULES.md), because the proofs rely on them. The decisions at its top are approved. If a proof only works with a weaker rule, ask first.
- **Never make a proof pass** with `proved = False`, `unproved` or an extra axiom, or by weakening a contract. Say which goal is open, and why.
- **Report what was checked and what wasn't.** "It compiles" isn't "it is proven".

## Rattle

- Its repository has to be at `../rattle`, with the compiler built in `rattle/build/rattle`. Building it takes over 2 hours, so check first whether it is there.
- Before writing any `.rt` or `.antt` file, read `../rattle/skills/rattle/SKILL.md` and `../rattle/skills/antt/SKILL.md`. Neither language is what it looks like.
- From `trial`: `bazel build --output_groups=code //sha256` compiles without proofs, `bazel run //sha256:sha256.dev` lists open goals, and `bazel build //sha256` proves.

## Tests

- `./test.sh` needs Docker, Go and a resolver for the processor of the Docker host. Rattle only makes programs for x86-64 Linux.
- Tests that depend on time run in seconds, because `docker/clock.c` simulates the calendar.

## Reviews

After each finished piece, and before you report it as done:

1. Run `./frozen.sh` and the tests that matter, and commit.
2. Run `review/review.sh`. It first proves the commit again in a separate clone, which takes some minutes the first time. Then Google's `agy` reviews the commits since the last review, and remembers the earlier ones. The first time it needs a BASE commit.
3. Try to reproduce every finding. Findings can be wrong, and so can their citations: read the RFC yourself.
4. Fix it, or refute it with a reason. Add refuted ones that could come back to `review/REJECTED.md`. Commit.
5. Write the answers to a file outside the repository, one line per finding, and run `review/review.sh -note FILE`.

Stop after three rounds. Tell the owner what was found, what was fixed, what was refuted and why, and what you still disagree on. Findings about frozen files or approved decisions always go to the owner first.

## Style

- Keep all prose short, in documents, comments and commits.
- Comments explain why the code is as it is, and never what it used to be.
