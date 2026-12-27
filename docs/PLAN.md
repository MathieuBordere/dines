# Plan

Build the resolver in Rattle, a language with proofs down to the program's bytes. It must pass the frozen tests, and its main rules must be proven. Status: the drafts of the [trial](../trial/README.md) (step 1) and of the [rules](RULES.md) (step 2) are written, and all proofs of the trial are done. On 25 December 2026 the owner decided to continue with Rattle, with the [estimate](#effort) below. Step 3 is done, and most of step 4: the [resolver](../resolver/README.md) runs and passes all 304 frozen tests. Of step 5, the first theorem is proven, and the second for UDP.

## Design
- **A pure core and a thin shell.** The core (packets, cache, resolving, DNSSEC, crypto) is one function: a state and an event go in, a new state and a list of actions come out. Time, random numbers and packets, with their sender, are part of the event. That makes it provable without a model of the network. The access list, the root key warning and reading the configuration are in the core too.
- **One thread.** The shell only moves packets, reads the clock and writes log lines, in a single event loop without blocking calls. Data races can't exist, and one thread is enough: Unbound passes the load tests with one.
- **Work in small portions.** Expensive checks, such as many signatures, are cut into bounded pieces, so that one question never holds up the others.
- **Written to be proven.** Bounded loops and explicit limits from the start, no open-ended recursion.
- **x86-64 only.** Rattle's proofs only cover x86-64 Linux, and the tests need the same processor as the program. Building and testing happen on the home server, not on the ARM Mac.

## Components

### 1. Packets
- Reads and writes messages, names and records, including compression, EDNS and all DNSSEC records. Unknown record types pass through unchanged.
- Produces the exact form of records that signatures cover. Names inside records become lowercase only for the types that require it, so not for NSEC (RFC 4034, section 6.2; RFC 6840, section 5.1).
- Writes names inside records without compression, which is always allowed and keeps the proof simple. Only the names in front of records are compressed. Accepts compressed names inside records only where RFC 3597 allows it.
- **Proven:** never crashes or reads outside a packet, always finishes, and reads back what it wrote.

### 2. Cache
- Stores answers, missing names, failures and data that failed validation, each with its own longest lifetime from the contract.
- One block of memory, reserved at the start: 16 MB if `cache-bytes` is not set. That bounds the cache, and avoids memory that is freed but not returned to Linux.
- The block has two parts: a ring of entries, in which new ones overwrite the oldest, and an index of their places, sorted by type, zone and name. There is no hash table, so colliding names can't slow it down. The owner approved this on 25 December 2026.
- Two ways to search, both in that index: by name and type, and by range for NSEC and NSEC3 proofs. The second answers missing names and wildcards, also with aliases (RFC 8198).
- Data that a client fetched with checking disabled is kept apart.
- **Proven:** never returns expired data, nothing outlives its signature, memory stays within `cache-bytes`, less trusted data never replaces more trusted data, and unchecked data never reaches a client that wants it checked.

### 3. Resolving
- One state machine per question: find the closest known servers, send a minimal name, follow referrals, CNAME and DNAME, and merge identical questions.
- Tries another server after a failure or a wrong signature, and one that failed before when no other works. Skips damaged and forged packets, and keeps waiting for the real reply.
- Answers special names itself: `localhost`, `invalid`, `onion` and the reverse zones of private networks.
- **Proven:** every question ends within its limits, a reply only counts if it matches an open query, servers are only believed about names in their own zone, and forbidden addresses are never queried.

### 4. DNSSEC
- Builds the chain from a trust anchor through DS and DNSKEY records to the answer. Checks NSEC and NSEC3 proofs, wildcards and expiry dates.
- Labels each result secure, insecure or bogus. Limits all signatures and hashes per question, whatever their key tags.
- **Proven:** "secure" only with a complete, valid chain or proof. "Insecure" only if the parent proves that there is no DS record, if all DS records use unsupported algorithms or digests, if a gap with the opt-out flag may hide an unsigned domain, for signatures themselves, or if the configuration says so. NSEC3 proofs that are too costly are never secure.

### 5. Crypto
- SHA-1, SHA-256, SHA-384 and SHA-512; RSA; ECDSA P-256 and P-384; Ed25519. It only checks signatures, so there are no secrets that timing could leak.
- Built on one shared big-number library. Tested with the standards' examples and Project Wycheproof's tricky signatures.
- **Proven first:** never crashes, always finishes, the hashes match their standard, big-number arithmetic is right, and every check on lengths, ranges, padding and keys is made.
- **Proven last:** a signature is accepted exactly when the standard's formulas accept it. Rattle's library already has the group law for curves like P-256 and P-384, which saves much of that work; I found none for Ed25519. If this costs too much, the owner decides whether tests are enough for a curve.

### 6. Network
- UDP and TCP over IPv4 and IPv6, for clients and towards name servers. A new random port and ID for each query, from the kernel's random generator. Truncation, large replies over TCP.
- Wakes at least once a second to read the calendar. Timeouts use the monotonic clock.
- The core checks the access list: the shell passes on each packet with its sender, and only sends what the core returns.
- **Proven:** the core never returns an answer for a client outside the access list, and limits on open connections and questions hold.

### 7. Operation
- Reads the configuration, writes the log, warns daily about unknown root keys, and starts and stops cleanly. The core decides when to warn.
- **Proven:** never crashes on any configuration, warns about each unknown root key once a day, and never about known, revoked or zone-signing keys. The rest is only tested.

## Order
1. **Trial, aimed at what could fail:**
   - A static program that echoes UDP and TCP over IPv4 and IPv6, reads both clocks, gets random numbers and stops on SIGTERM: every system call that the shell needs. It runs under the simulated clock of the tests.
   - SHA-256 and big-number multiplication, both proven.
   - The speed of RSA-4096 and P-384 checks, not proven yet.
   - Whether the group law in Rattle's library fits P-256 and P-384 as we would write them. It is a theorem, not code: we write the arithmetic, and need the theorem to prove it.

   *Result: a decision to continue or switch to Go, and a real estimate of the effort.*
2. **Rules:** write what each component guarantees, in plain language next to the formal version, with the RFC sections. This also settles unclear cases, such as Ed25519's edge cases. *Result: rules that the owner approved; proofs rely on nothing else.*
3. **Resolver with its proofs:** packets, cache, resolving, DNSSEC, network, then operation. Each is proven as it is written, because code that was only written to pass tests is hard to prove later. Crypto gets its first group of proofs. *Result: all frozen tests pass, and the main rules hold if the crypto is right.*
4. **The rest of the crypto proofs:** RSA, ECDSA, Ed25519. *Result: that condition is gone.*
5. **Whole program:** one theorem that joins the parts, with a list of everything it still assumes. See its [design](THEOREM.md). *Done on 27 December 2026.*
6. **Use:** a [comparison with Unbound](../resolver/README.md#comparison-with-unbound) on real domains, *done on 27 December 2026*, then the [target environment](ENVIRONMENT.md), beside the current DNS at first.

From step 3 on, the frozen tests of the finished parts run after every change. If one looks wrong, work stops until the owner decides.

## Effort

About **26 hours** of Claude's working time, and between 12 and 46. That includes building and testing, but not the time that the owner needs for decisions.

| Part | Lines of code | Lines of specifications and proofs | Hours |
|---|---|---|---|
| Packets | 800 | 4,000 | 2.5 |
| Cache | 800 | 4,800 | 2.5 |
| Resolving | 1,500 | 6,000 | 3.5 |
| DNSSEC | 1,200 | 7,200 | 4 |
| Crypto, first group of proofs | 1,000 | 4,000 | 2.5 |
| Network and operation | 1,300 | 2,600 | 2 |
| Crypto, the rest (step 4) | | 6,000 | 3 |
| Whole program (step 5) | | 2,500 | 1 |
| Passing the frozen tests | | | 3 |
| Reviews | | | 2 |

- **Speed, measured:** the last proofs of the trial took 7 minutes for 240 lines, so 35 a minute, with all checks. They had lemmas from the drafts to build on, so harder ones will be slower. Writing the trial's drafts went at 80 a minute, and the test suite at 20, with the owner's decisions in between. The hours use 35. The range uses 80 and 20, with 1 to 4 hours for reviews and 2 to 6 for the tests.
- **Lines, guessed:** `sha256` has 3 lines of specifications and proofs for each line of code, and `number` 8. Rattle's larger examples have 3 to 9. The table assumes 2 to 6, and the lines of code are a guess too.
- **Least certain:** resolving and DNSSEC, since the trial proved only arithmetic and loops, and no rules over many steps. Then the rest of the crypto: nothing was tried yet for arithmetic modulo a prime.
- **Checkpoint:** packets come first. If they take over 5 hours, or over 10 lines of proof for each line of code, the owner decides again.
- **Packets, measured:** 53 minutes with three reviews, for 851 lines of code and 4,032 of specifications and proofs. The other parts may be harder, so their estimates stay.
- **Cache, measured:** 75 minutes with four reviews, for 1,070 lines of code and 4,172 of specifications and proofs.
- **Resolving, measured:** 2 hours and 20 minutes with four reviews, for about 2,700 lines of code and 3,700 of specifications and proofs. That an answer has the right records is only tested.
- **The rules for DNSSEC, measured:** 53 minutes with two reviews, for 1,792 lines of code and 2,174 of specifications and proofs. Fetching keys and DS records comes on top.
- **Validation in the lookup, measured:** 1 hour and 35 minutes with three reviews, for about 2,100 lines of code and 2,700 of specifications and proofs. That the right things are asked is only tested.
- **Crypto, measured:** about 65 minutes with two reviews, for 1,851 lines of code and 5,349 of specifications and proofs. That includes most of step 4: a signature is accepted exactly when the standards' formulas accept it. That those formulas add points is taken from the literature.
- **Network and operation, measured:** about 80 minutes with four reviews, for about 3,400 lines of code and 2,800 of specifications and proofs. That includes passing the frozen tests, of which only two failed at first. The loop around the sockets was only tested then.
- **The first theorem of step 5, measured:** about 2 hours and 15 minutes with two reviews, for about 4,700 lines of specifications and proofs. That includes new promises in four crates.
- **The second theorem of step 5, measured:** about 1 hour and 15 minutes with two reviews, for about 5,000 lines of specifications and proofs, and a new loop around the sockets. The design came before that.
- **The same for TCP, measured:** about 55 minutes with three reviews, for about 1,700 more lines of specifications and proofs.
- **In Go, without proofs,** the same code would take about 8 hours, tests and reviews included. It needs no crypto of its own.

## Limits and risks
- **Not proven:** that it always finds an existing answer, its speed, and running out of memory outside the cache. The tests cover these.
- **Still trusted:** Rattle's own tools and known holes, its model of Linux and the processor, and our own rules.
- **Rattle is an unmaintained research preview,** "not for production".
- **Slow crypto** could break the contract's limits. The trial measures it.
- **Wrong rules** are the biggest risk for DNSSEC, whose rules are spread over many RFCs. The tests check them independently.

## Decisions
- **Our own packet parser,** because of the rule to use only the standard library. The third-party `rattle-dns` lists no DNSSEC records either.
- **Go is the fallback.** Its standard library has all the crypto and makes static programs. It needs `//go:debug rsa1024min=0` for the short RSA keys in the scenarios, and a limit on its memory.
