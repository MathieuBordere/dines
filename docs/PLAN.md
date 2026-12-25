# Plan

Build the resolver in Rattle, a language with proofs down to the program's bytes. It must pass the frozen tests, and its main rules must be proven. Status: proposal, for review.

## Components
Each one lists what it does, then what we prove about it.

- **Packets:** read and write DNS messages. Never crashes, always finishes, and reads back what it wrote.
- **Cache:** remember answers and failures. Never returns expired records, stays within its memory, and never lets untrusted data replace trusted data.
- **Resolving:** follow referrals and aliases from the root to an answer. Every question stops within its work limit, and servers are only believed about their own names.
- **DNSSEC:** decide what is authentic. "Authenticated" only with a complete chain of signatures from a trust anchor, or a valid proof that a name is missing.
- **Crypto:** check SHA, RSA, ECDSA and Ed25519 signatures. Each matches its standard. It handles no secrets, so timing leaks don't matter.
- **Network:** talk to clients and name servers over UDP and TCP. No data races, and only allowed clients get answers. IDs and ports come from the kernel's random generator.
- **Operation:** configuration, clock, log, root key warning, start and stop. Never crashes; the rest is only tested.

## Order
1. **Trial:** build Rattle, then write and prove the cache. Then decide whether to continue or switch to Go.
2. **Rules:** write down what each component must guarantee, in plain language and formally. The owner approves them before any proof relies on them.
3. **Working resolver:** all components, tested but not all proven, until the frozen tests pass.
4. **Proofs:** one component at a time, crypto last. The tests keep passing after each.
5. **Whole program:** one theorem that joins the parts, with a list of everything it assumes.
6. **Use:** run it in the [target environment](ENVIRONMENT.md), beside the current DNS at first.

## Limits and risks
- Not proven: that it always finds an existing answer, its speed, and running out of memory. The tests cover these.
- Still trusted: Rattle's own tools and known holes, its model of Linux and the processor, and our own rules.
- Rattle is an unmaintained research preview, "not for production". The trial shows early whether it is workable.
- Our crypto may be too slow for the contract's limits. We measure that in step 3, before proving it.

## Open decisions
- Write our own packet parser (proposed), or use the third-party `rattle-dns`?
- Is Go the right fallback if the trial fails?
