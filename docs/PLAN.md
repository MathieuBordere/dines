# Plan

Build the resolver in Rattle, a language with proofs down to the program's bytes. It must pass the frozen tests, and its main rules must be proven. Status: proposal, for review.

## Design
- **A pure core and a thin shell.** The core (packets, cache, resolving, DNSSEC, crypto) makes all decisions. It gets the time, random numbers and incoming packets as input, and returns what to send. That makes it provable without a model of the network.
- **The shell** (network, operation) moves packets, reads the clock and enforces time limits. It is small, and mostly tested.
- Components only meet through small interfaces with contracts, so each can be proven and replaced on its own.

## Components

### 1. Packets
- Reads and writes messages, names and records, including compression, EDNS and all DNSSEC records. Unknown record types pass through unchanged.
- Produces the exact form of records that signatures cover, and the DNSSEC order of names.
- **Proven:** never crashes or reads outside a packet, always finishes, and reads back what it wrote.

### 2. Cache
- Stores answers, missing names, failures and data that failed validation, each with its own longest lifetime from the contract.
- Marks how far each entry can be trusted. Throws out old entries when full.
- **Proven:** never returns expired data, nothing outlives its signature, memory stays within `cache-bytes`, and less trusted data never replaces more trusted data.

### 3. Resolving
- One state machine per question: find the closest known servers, send a minimal name, follow referrals and aliases, and try another server on failure.
- Merges identical questions. Keeps count of queries, time and aliases.
- **Proven:** every question ends within its limits, a reply only counts if it matches an open query, servers are only believed about names in their own zone, and forbidden addresses are never queried.

### 4. DNSSEC
- Builds the chain from a trust anchor through DS and DNSKEY records to the answer. Checks NSEC and NSEC3 proofs, wildcards and expiry dates.
- Labels each result secure, insecure or bogus. Limits the number of signatures and hashes per question. Answers from cached proofs (RFC 8198).
- **Proven:** "secure" only with a complete, valid chain or proof, "insecure" only if the parent proves it or the configuration says so, and the work limits hold.

### 5. Crypto
- SHA-1, SHA-256, SHA-384 and SHA-512; RSA; ECDSA P-256 and P-384; Ed25519. It only checks signatures, so there are no secrets that timing could leak.
- Built on one shared big-number library. Tested with the standards' examples and Project Wycheproof's tricky signatures first.
- **Proven:** accepts a signature exactly when its standard does, including every check on keys and padding.

### 6. Network
- UDP and TCP for clients, and towards name servers. A new random port and ID for each query, from the kernel's random generator. Access list, truncation, large replies over TCP.
- Slow clients or servers never hold up others.
- **Proven:** no data races, and clients outside the access list get no answer.

### 7. Operation
- Reads the configuration, writes the log, warns daily about unknown root keys, and starts and stops cleanly. Follows the calendar when it jumps.
- **Proven:** never crashes on any configuration. The rest is only tested.

## Order
1. **Trial:** build Rattle, then write and prove a small version of the cache. *Result: a decision to continue or switch to Go, based on effort, proof time and speed.*
2. **Rules:** write what each component guarantees, in plain language next to the formal version, with the RFC sections. *Result: rules that the owner approved; proofs rely on nothing else.*
3. **Working resolver:** packets, resolving, cache and network first, then DNSSEC and crypto, then operation. Crypto speed is measured here. *Result: all frozen tests pass, nothing proven beyond the trial.*
4. **Proofs of the core:** packets, cache, resolving, DNSSEC. The proofs of DNSSEC take the crypto as given for now. *Result: the main rules hold, assuming the crypto is right.*
5. **Proofs of the crypto:** hashes, RSA, ECDSA, Ed25519. *Result: that assumption is gone.*
6. **Proofs of the shell, and the whole program:** one theorem that joins the parts, with a list of everything it still assumes.
7. **Use:** a comparison with Unbound on real domains, then the [target environment](ENVIRONMENT.md), beside the current DNS at first.

The frozen tests run after every step. If one looks wrong, work stops until the owner decides. The total is roughly 20 hours of Claude's working time, give or take a factor of 3, plus waiting for builds and proofs.

## Limits and risks
- **Not proven:** that it always finds an existing answer, its speed, and running out of memory outside the cache. The tests cover these.
- **Still trusted:** Rattle's own tools and known holes, its model of Linux and the processor, and our own rules.
- **Rattle is an unmaintained research preview,** "not for production". The trial shows early whether it is workable.
- **Slow crypto** could break the contract's limits. That shows in step 3, before we spend time proving it.
- **Wrong rules** are the biggest risk for DNSSEC, whose rules are spread over many RFCs. The tests check them independently.

## Open decisions
- Write our own packet parser (proposed), or use the third-party `rattle-dns`, which lists no DNSSEC records?
- Is Go the right fallback if the trial fails?
