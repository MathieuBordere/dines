# The trial of Rattle

Drafts for step 1 of [the plan](../docs/PLAN.md). Rattle compiles all of them. `sha256` is proven, **the other programs are not yet**.

| Folder | What it is |
|---|---|
| `echo` | UDP and TCP over IPv4 and IPv6, both clocks, random numbers, SIGTERM |
| `echotest` | Go program that tests `echo` |
| `sha256` | SHA-256, with the standard as its rules |
| `number` | multiplication of big numbers, with its rules |
| `speed` | RSA-4096 and P-384 checks, to measure and not to prove |
| `vectors` | Go program that downloads Wycheproof's signature tests for `speed` |
| `curve` | proof that `speed`'s formulas for points are those of the group law |

## What was checked

| Part | Check | Result |
|---|---|---|
| `sha256` | `bazel build //sha256` | proven: for data of less than 2^61 bytes it returns the digest that its rules define, without panics or axioms |
| The same proof, with 10 deliberate mistakes in the code | the same | all refused |
| Lemmas of `number` | AnTT | accepted, without axioms |
| Rules of SHA-256 | AnTT computes 3 known digests from them | right |
| `curve` | AnTT with its Mathlib | accepted, with 2 axioms |
| Logic of `sha256` | as Rust, against 301 digests | all right |
| `speed`, and `number` with it | in Rattle on x86-64, against 260 RSA-4096 and 280 P-384 signatures, of which 2 our own | all right |
| `echo` | in Rattle on x86-64, with `echotest`, also under the frozen tests' clock | passed |

"As Rust" means that a script removed the contracts, and Rust compiled the rest.

## Open goals

What the default tactic leaves, from the first run of the `.dev` targets:

| Draft | Goals |
|---|---|
| `number` | `add_multiple`: `words-preserved`. `multiply`: `rows-preserved`, `returns` |
| `echo` | Has no proofs yet. `checked`, `watch`, `change` and `random` have open goals, and later functions may too |

All loops have their invariant, and most goals follow from it already. Next: the open goals of `number`, then `echo`.

## The group law

It fits. For curves y² = x³ - 3x + b, `double` computes exactly the library's doubling. `sum` gives the same point as the library's addition, for two points on the curve that aren't at infinity and have different x. The library also proves that the points form a group.

- **We may not need the group.** If the rules define `k * P` by the same doubling and adding as the code, no step has to be regrouped, and the whole law drops out. That also solves Ed25519, whose kind of curve the library lacks. The price is a plain, slower algorithm, which is the one that `speed` measures.
- **Using the library costs** two axioms (excluded middle and choice), an extra package in Rattle's build, and 8 minutes of processor time for this file alone.
- **Open either way:** arithmetic modulo a prime, and a proof that the primes are prime. The library has Lucas's test for that. It needs all prime factors of p - 1.

## Speed

Per check, on the home server (Ryzen 5 8500G):

| | Rattle, average | Rattle, slowest | Same code in Rust, average |
|---|---|---|---|
| RSA-4096 | 0.13 to 0.15 ms | 0.18 ms | 0.15 to 0.18 ms |
| P-384 | 0.7 ms | 1.0 ms | 0.9 ms |

So Rattle is about as fast as Rust here. These are unproven builds, with only 7 valid RSA-4096 signatures.

The RSA keys here have the usual exponent, 65537. A key's owner can pick one as long as the modulus, which makes a check hundreds of times slower, so exponents need a limit too.

The contract allows 1 second of processor time per question, however many signatures the servers send. So the resolver has to limit its checks per question. The [rules](../docs/RULES.md) allow 60. At 1 ms each that is 60 ms, so speed is no obstacle.

## Running it

Rattle's repository belongs in `rattle`, beside this one. In this folder, on x86-64 Linux:

```sh
bazel build //speed                                      # compiles, without proofs
bazel build --output_groups=code //sha256 //number       # the same, for libraries
bazel run //sha256:sha256.dev                            # lists the open goals
bazel build //sha256 //number //echo                     # proves; fails while goals are open
go run ./vectors > vectors.txt
bazel-bin/speed/speed < vectors.txt
antt check curve/src/Formulas.antt
```

`echo` only gets a program from Bazel once it is proven. To test it before that, from Rattle's folder:

```sh
lib=../../dines/trial/bazel-bin/external/rattle+/library
build/rattle build --unproved --crate-name echo --output echo.bin \
    --library-crates core,os,access,heap,global,alloc,std \
    $(for c in core os access heap global alloc std; do echo $c=$lib/$c/$c.rti; done) \
    echo=../../dines/trial/echo/src/main.rt,core,std
```

Then, in this folder: `go run ./echotest ../../rattle/rattle/echo.bin`. With `-clock`, it also needs the program `/usr/local/bin/clock` from the Docker image `dines-test`.
