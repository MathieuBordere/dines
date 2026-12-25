# The trial of Rattle

Drafts for step 1 of [the plan](../docs/PLAN.md). They were written before Rattle's compiler was ready, so **Rattle has compiled none of this yet**, and no program is proven.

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
| Lemmas of `sha256` and `number` | AnTT | accepted, without axioms |
| Rules of SHA-256 | AnTT computes 3 known digests from them | right |
| `curve` | AnTT with its Mathlib | accepted, with 2 axioms |
| Logic of `sha256` | as Rust, against 301 digests | all right |
| Logic of `speed` and `number` | as Rust, against 258 RSA-4096 and 280 P-384 tests, and 2 of our own | all right |
| Logic of `echo` | as Rust on ARM with stand-ins for the system calls, under the frozen tests' clock | passed |

"As Rust" means that a script removed the contracts, and Rust compiled the rest.

Still to do with the compiler: compile, prove that the code meets its contracts, and run on x86-64. `proofs/Invariants.antt` and `proofs/Lib.antt` are the least certain part, because only the compiler shows the exact goals.

## The group law

It fits. For curves y² = x³ - 3x + b, `double` computes exactly the library's doubling. `sum` gives the same point as the library's addition, for two points on the curve that aren't at infinity and have different x. The library also proves that the points form a group.

- **We may not need the group.** If the rules define `k * P` by the same doubling and adding as the code, no step has to be regrouped, and the whole law drops out. That also solves Ed25519, whose kind of curve the library lacks. The price is a plain, slower algorithm, which is the one that `speed` measures.
- **Using the library costs** two axioms (excluded middle and choice), an extra package in Rattle's build, and 8 minutes of processor time for this file alone.
- **Open either way:** arithmetic modulo a prime, and a proof that the primes are prime. The library has Lucas's test for that. It needs all prime factors of p - 1.

## Speed

The same algorithms in Rust on the home server (Ryzen 5 8500G), per check:

| | Average | Slowest |
|---|---|---|
| RSA-4096 | 0.15 to 0.18 ms | 0.24 ms |
| P-384 | 0.9 ms | 1.1 ms |

The RSA keys here have the usual exponent, 65537. A key's owner can pick one as long as the modulus, which makes a check hundreds of times slower, so exponents need a limit too.

The contract allows 1 second of processor time per question, however many signatures the servers send. So the resolver has to limit its checks per question. With 60 checks in half a second, one may take 8 ms: Rattle may be about 7 times slower than Rust. The limit itself is still to be chosen.

## Running it

Rattle's repository belongs in `rattle`, beside this one. In this folder, on x86-64 Linux:

```sh
bazel build //sha256 //number //echo //speed
go run ./echotest bazel-bin/echo/echo
go run ./vectors > vectors.txt
bazel-bin/speed/speed < vectors.txt
antt check curve/src/Formulas.antt
```

The first line has never run, so names and paths may still change.
