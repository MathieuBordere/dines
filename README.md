<h1><img src="docs/logo.svg" alt="dines" width="264"></h1>

A recursive DNS resolver that validates DNSSEC, with machine-checked proofs that it keeps its main rules. Written from scratch for a home network, in [Rattle](https://github.com/anthropics/rattle), a language that looks like Rust and has proofs down to the program's bytes.

> [!WARNING]
> This is an experiment. It has answered the lookups of one home since 28 December 2026, and that is all the practice it has. Rattle itself is an unmaintained research preview without a security audit.

## Why you might want it

A resolver reads packets from strangers all day, and your whole network believes what it says. Most of the common ones are written in C or C++, where one mistake in a parser can hand over the machine. In dines, no packet can cause a panic, and an answer is only marked as secure if a chain of valid signatures leads to it from a trust anchor. A proof checker has verified both, for every possible input. The proofs have limits, such as when a signature was valid, and [they are listed](#what-isnt-proven).

It is also small. Next to Unbound 1.26.3, on one core of a Ryzen 5 8500G:

| | dines | Unbound |
|---|---|---|
| Memory after the start | 0.8 MB | 14 MB |
| Memory with a full cache of 16 MB | 17 MB | 36 MB |
| Answers from the cache, per second | 120,000 | 150,000 to 165,000 |
| Half of new `www` names answered within | 102 to 111 ms | 81 to 95 ms |

So Unbound is faster, and it can use more cores, which dines can't. You won't notice at home. [How this was measured](resolver/README.md#speed-and-memory)

The whole program is one static file of 637 kB. It needs no libraries and writes no files, so its [container](container/README.md) holds that file, a short configuration and nothing else.

Use something else if you need encrypted DNS, block lists, local names or forwarding, because dines has none of them. It only runs on x86-64 Linux.

## What is proven

Two [theorems](docs/THEOREM.md) join the proofs of all parts, for any configuration that the program accepts, and for whatever clients and name servers send. Among other things, they say:

- **No crashes:** the program never panics.
- **Secure means secure:** an answer only gets the AD flag if a complete chain of valid signatures leads to it from a trust anchor. Data that fails validation only reaches clients that switch checking off.
- **Right replies:** each reply goes out at most once, to the client that asked, with what was found for its question. Clients outside the access list get nothing.
- **Bounded work:** one question causes at most 150 queries, and none goes to a forbidden address.
- **On time:** whenever the program waits for something to happen, no question that it took up has been open for 13 seconds.

The second theorem ties all this to the system calls of the program. There are about 15,000 lines of Rattle, and 36,000 of specifications and proofs. Everything is proven without axioms.

## What isn't proven

In short:

- **That it finds an answer that exists.** SERVFAIL is always allowed.
- **That it gets on and keeps its connections,** how fast it is, and that it has enough memory.
- **That data is still valid at the moment of the answer.** At the system calls, it is only proven that each signature was valid at some time. The cache is proven to drop what has expired, but not that it is asked with the right time.
- **That trust anchors and domains in the configuration are read as they are written.**
- **That the [rules](docs/RULES.md) say what the RFCs mean.** Proofs only show that the program follows them.
- **What the proofs build on:** the cryptography itself, Rattle, Linux and the hardware.

Tests cover most of this, but never show that there are no mistakes.

<details>
<summary><b>The whole list</b>, with the reasons and the tests</summary>

What the two [theorems](docs/THEOREM.md) say is proven, without axioms: one about the server for any series of events, and one that ties its events and replies to the system calls of the program. This is the whole list of what they leave out or assume. Tests can find mistakes there, but never show that there are none.

**What the program does with connections.** For UDP and TCP it is proven that the server gets what came in as it came, that the program hands each reply to Linux once and for the right client, and that queries go only where they should. Not proven is:

- that each reply over UDP goes out. If Linux refuses one, for example because its buffer is full, the program doesn't try again. The client has to ask once more.
- that it keeps a connection. It could hang up on any client or name server at any time, and then a reply over TCP is lost or cut off.
- that it accepts each connection, and reads all that comes in. What it does read reaches the server in order, without gaps.

The frozen tests and `resolvertest` test all this, but not what happens when Linux refuses a reply.

**What the program does with its time.** It is proven that it only waits when the server has nothing left to do, at most a second, and never past the time when the next question needs a reply. Not proven is:

- that it gets on: a system call that hangs, or work that never ends, would stop it. So the 13 seconds for a reply hold whenever the program waits, and not as a promise that it comes.
- that it tries each query. It could report one as failed that it never sent.
- that it closes the sockets that it no longer needs, and sets their options right. It refuses descriptors from 4,096 on. The one for signals isn't followed by the proof.
- that it keeps each random number for something useful. It only draws a new one after the last was used, but could waste one on an event in which nothing happens.
- that a warning reaches its reader: Linux may write only a part of a line
- that it starts with a right configuration, and ends after SIGTERM

These are tested too, by the same tests.

**What the proofs assume.** If one of these is wrong, so may be all the rest:

| Assumed | Why | Tested |
|---|---|---|
| The [rules](docs/RULES.md) and their formal version say what the RFCs mean | A proof can't compare with prose | The frozen tests, which know nothing of the rules |
| Nobody can forge signatures, or find two inputs with the same hash | Nobody can prove that yet | Can't be |
| The formulas for curves add points, and the constants of the curves are right | Taken from the literature | `cryptotest`, and Project Wycheproof |
| Trust anchors, names and other text of the configuration mean what we read | Only the type and class of an anchor is proven. Rattle's library promises little about text. | `configtest`, and the frozen tests |
| The clocks are right | The program has no others | No. The frozen tests only cover jumps of the calendar. |
| Rattle: its checker, compiler, library, and models of Linux and the processor, with the holes in its `docs/THREAT_MODEL.md` | It can't prove itself | The frozen tests run the real program |
| Linux and the hardware do what those models say. That includes that a packet or connection comes from the address that Linux names, that `sendto` sends what it takes, and that Linux keeps connections apart. | | The same |

**What the theorem doesn't say.** The code should do this, but the proofs allow it not to:

| Not proven | Why | Tested |
|---|---|---|
| Of the whole program: that each signature was valid at the time of an event. The theorem about the server says so, but the one about the system calls only that it was valid at some time. | Its settings are chosen before the clocks are read | Frozen tests |
| An answer that exists is found, and valid data is never called bogus. SERVFAIL is always allowed. | It depends on servers, and would need a proof of the whole search | Frozen tests, `lookuptest` |
| An insecure answer is what its zone has | Nobody can know without signatures | Frozen tests |
| The cache only gets what a server may say about its own zone (R2 to R4). What a reply says is proven, but not that only this is remembered. For signed zones, the signatures protect answers anyway. | Not tried | Frozen attack tests, `lookuptest` |
| Servers only see more of a name after they showed that it lies in their zone (R7) | Not tried. How much each step shows is proven. | Frozen tests, `lookuptest` |
| Data from the cache hasn't expired, and has the right TTL (C1 to C5). The cache is proven to keep to that for the time that it is given, but not that `lookup` gives it the time of the question. | The contracts between the two don't mention time | Frozen tests, `lookuptest` |
| All parts of an answer from the cache are valid at the same moment (C6) | The same | No |
| A question has one budget. The theorem says that it is at most 60 signatures. That it never grows is proven for each step, and that each check costs one in `Checker`. That there is no way around it, and the 300 hashes, can be read in the code. | The state that the theorem sees has only the 60 checks | Frozen tests, such as KeyTrap, and `dnssectest` |
| A reply that fits is sent whole. TC, or SERVFAIL over TCP, is always allowed. | Would make the contract much longer | Frozen tests, `resolvertest` |
| Each connection gets its turn, so a question over TCP may wait before its 13 seconds start | Not tried | `resolvertest` |
| The first check of the root keys begins soon, and the root itself sent the keys that a warning is about. It is proven that the cache of the server holds them as failed then. | Depends on the loop, and on servers | Frozen tests |
| Data ends with the signatures of its zone's keys. It does end with its own. | No RFC asks for it | No |
| Signatures that a client gets are valid | They are passed on, and the client checks them itself | No |
| Each socket of a finished query is closed, and no other. Only for a packet over UDP that fits no query it is proven that none closes. | Not tried | `lookuptest` |
| How fast it is | Rattle has no proofs about time | Frozen load tests |
| It has enough memory. The cache's limit is proven, without what the allocator adds. If memory or stack run out, the program ends. | Rattle doesn't model it | Frozen tests measure it |
| Reading a configuration ends, a right one is accepted, and a wrong one stops the program with the right message. It is proven that reading never panics, and what an accepted one means. | Rattle's library doesn't promise that its reader for addresses ends. The rest wasn't tried. | `configtest`, and the frozen tests |

</details>

The lists in the [resolver's README](resolver/README.md) have more detail on each part.

## How it was checked otherwise

- **Frozen tests:** all 304 pass. They were written before the resolver, checked on Unbound and Knot Resolver, and can't be changed without the owner. They run the real program against a simulated internet, with attacks such as spoofing, KeyTrap and NXNSAttack.
- **The real internet:** of [4,111 questions](resolver/README.md#comparison-with-unbound) about real domains, Unbound answered none that this resolver failed.
- **Reviews:** Claude wrote the code, the proofs and the tests. Another AI, Google's `agy`, [reviews](review/INSTRUCTIONS.md) each finished piece. The owner approves the rules that the proofs rely on, and the choices that the RFCs leave open.

## Trying it

This needs x86-64 Linux, [Bazelisk](https://bazel.build/install/bazelisk) installed as `bazel`, and Rattle's repository in `rattle`, beside this one. [Build Rattle's compiler](https://github.com/anthropics/rattle/blob/main/rattle/README.md#building-from-source) first, which takes hours. This project uses its commit `3237c14`.

Then build the resolver, which also checks all its proofs, and start it with the addresses and keys of the root:

```sh
cd resolver
bazel build //resolver
{ echo 'listen 127.0.0.1:5300'; echo 'allow 127.0.0.0/8'; cat compare/root.conf; } > /tmp/dines.conf
bazel-bin/resolver/resolver /tmp/dines.conf
```

And in another terminal:

```sh
dig @127.0.0.1 -p 5300 +dnssec example.com
```

The [contract](docs/CONTRACT.md#configuration) lists all settings. If every lookup fails, your network may redirect DNS to a resolver of its own.

## Running the tests

This needs Docker and Go. The tests run in containers without a network, and take any resolver that follows the [contract](docs/CONTRACT.md), in any language.

```sh
./test.sh -resolver PROGRAM              # test a resolver
./test.sh -resolver PROGRAM -run cache/  # only some tests, by regular expression
./test.sh                                # check the tests on Unbound and Knot Resolver
./test.sh -faults                        # check that the tests catch deliberate mistakes
./frozen.sh                              # check that nothing frozen has changed
```

Add `-v` for the details of failures. `PROGRAM` is a statically linked Linux program for the processor of the Docker host, such as `resolver/bazel-bin/resolver/resolver`. The full suite takes about 7 minutes on the two reference resolvers. The [resolver's README](resolver/README.md#running-it) has the tests of its parts.

## Documents

| | |
|---|---|
| [Resolver](resolver/README.md) | Its parts, and what is proven, tested and left open for each |
| [Theorem](docs/THEOREM.md) | What is proven about the whole program, and what that assumes |
| [Rules](docs/RULES.md) | What the proofs rely on, in plain language |
| [Contract](docs/CONTRACT.md) | What the resolver must do, and how to configure it |
| [Plan](docs/PLAN.md) | The design, the order of work, and how long it took |
| [Test plan](docs/TESTPLAN.md) | What is tested, how the tests themselves are checked, and what is frozen |
| [Environment](docs/ENVIRONMENT.md) | Where the resolver will run |
| [Container](container/README.md) | How to build its container, set it up on Proxmox and OpenWrt, and undo it |
| [Scenarios](testdata/scenarios/README.md) | Where the imported tests come from, and which were left out |

## Layout

| Path | Contents | Frozen |
|---|---|---|
| `resolver` | The resolver, its proofs and the tests of its parts | No |
| `internal/dnstest` | The frozen tests, the simulated internet and a small DNS library for them | Yes |
| `internal/faults` | The list of deliberate mistakes | Yes |
| `cmd/harness` | Runs the tests inside a container | Yes |
| `cmd/reference` | Makes Unbound and Knot Resolver follow the contract | Yes |
| `docker` | The container image of the tests, and the program that simulates the calendar | Yes |
| `testdata/scenarios` | Tests from Deckard and Unbound | Yes |
| `container` | The container for daily use, its test and the steps to set it up | No |
| `trial` | Drafts that tried out Rattle | No |
| `review` | Lets another AI review commits | No |
| `docs` | The documents above; the contract and the test plan are frozen | Partly |

## License

Copyright 2026 Mathieu Bordere. Licensed under the [Apache License 2.0](LICENSE).

Two folders have licenses of their own: the scenarios from [Deckard](testdata/scenarios/deckard) and [Unbound](testdata/scenarios/unbound). A built resolver also contains parts of Rattle's library, which has its own [license and notices](https://github.com/anthropics/rattle/blob/main/NOTICE).
