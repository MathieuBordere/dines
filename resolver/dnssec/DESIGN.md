# Design: validation

The rules D1 to D16 in [RULES.md](../../docs/RULES.md) say what is true. This says how the resolver gets there. The owner approved it, with the choices N to Y, on 26 December 2026. The choices A to M are in [the design of `lookup`](../lookup/DESIGN.md).

## Parts

1. `dnssec`: pure functions for D1 to D11. They get records, the time and keys, and give a label. No cache, no queries. They get the crypto through a trait with a ghost specification (`fits` for signatures, `digest`, `hash`), so their proofs don't depend on how it is built, and tests can use a list of valid signatures instead.
2. `crypto`: SHA-1, SHA-2, RSA, ECDSA and Ed25519 behind that trait, with the first group of proofs: no panics, it ends, hashes match their standard, and all checks on lengths and ranges are made (K1 to K7).
3. `lookup`: fetches keys and DS records, and labels everything before it goes into the cache or to a client.

In this order, because wrong rules are the biggest risk.

## How a question validates

- Going up: a set is judged with the keys of the zone that signed it. Those need the DS set of that zone, which is a set of the zone above. This goes on up to a zone whose keys are known to be secure, or to a trust anchor. Each step has a shorter name, so it ends. Then it comes back down and judges each set.
- DS sets and proofs that come with a referral are kept as unchecked evidence. If they are missing or don't hold, the zone above is asked for the DS set. So usually only the DNSKEY sets cost queries: one for each signed zone that isn't in the cache yet.
- Goals (judge this set, get the keys of this zone) go on the stack of the question that already holds its descents. The same limits count for all: 13 s, 150 queries, and new ones below.

## Choices

- N. Of the signatures of a set, only those of one signer count: the deepest zone that may speak for its name and type by D1. An honest set has only one signer.
- O. If a set has no signature, and the servers' zone is secure, the resolver asks that zone for DS records of the names between it and the owner, from the top. A DS question stops above its own name. An SOA record in the reply is only a hint for which name to ask first.
  - It ends as insecure at a proof of an unsigned delegation (D11.2), or at a secure DS set that we don't support (D11.3).
  - If a secure DS set leads to a secure zone below, it goes on from there.
  - It ends as bogus after 20 names, at a DS answer that is bogus by P, or if a name is proven missing without opt-out. If all servers fail, T applies.
  - These questions go straight to the servers of that zone, without minimal names in between. They show nothing new, because these servers were already asked for the whole name. Their results are cached, so another try of P doesn't repeat them.
  - If a zone says that it has no DNSKEY records, its own signature can't show that, so this also counts as a set without a signature.
  - RRSIG records that were asked for are insecure right away (D11.5).
- P. A bogus reply rules its server out for this exchange, and the next one is asked. After 3 bogus replies in one exchange, or when no server is left and at least one reply was bogus, the set is bogus. Only then it is remembered as bogus. If servers only failed, T applies. This also goes for keys and DS records.
- Q. A question has 60 checks (D16). A digest of a key for a DS record counts as one too. Both are only tried if tag and algorithm agree, and if the key may sign zones by D1. What we don't support, and SHA-1 digests that decision 3 rules out, is skipped before and costs nothing.
- R. A question has 300 hashes of names for NSEC3, of at most 50 extra rounds each. The same name, salt and rounds count once. Beyond that the proof doesn't count.
- S. With the CD flag nothing is validated and no keys are fetched. What arrives is remembered as unchecked, in a place of its own, so it never replaces checked data. Checked data in the cache is used. Unchecked proofs never serve for U.
- T. If keys or DS records can't be fetched, the answer is SERVFAIL and remembered for 10 s, like other failures. It isn't remembered as bogus.
- U. Before a server is asked, cached proofs of the closest secure zone that may speak for the name and type are tried (D15): missing names, missing types, and wildcards. For NSEC3 the salt and rounds come from a cached record of that zone, and all records of one proof must agree on them. A cached wildcard answers under the name that was asked. Checked proofs from referrals and wildcard answers are kept for this too. An opt-out gap never serves for it, neither for the next closer name nor for the wildcard. SERVFAIL never comes from this: if the proofs don't fit, the servers are asked.
- V. Keys, DS sets and proofs that a DS set is missing are ordinary entries of the cache, with their own label and lifetime. There is no separate store for keys.
- W. Trust anchors, insecure domains and `sha1-signatures` are settings that never change while it runs. `lookup` fetches the root's keys when a question needs them. For O2 and O3 the program asks for them when it starts and then daily, also without clients.
- X. Questions for type ANY get NOTIMP, which is honest and costs no work. RFC 8482 describes three other ways, but these either look up more or claim that the name exists.
- Y. A matching NSEC record never proves that NSEC or RRSIG records are missing, because these bits must be ignored (RFC 4035, section 5.4). Such an answer is bogus. A matching NSEC3 record does prove it, since it has an owner of its own.

## What will be proven

- Every entry with the label secure has a complete derivation by D1 to D10 from a trust anchor, each step valid at the moment of its check, and the entry itself at the moment it arrived. The derivation is about the name and type under which the entry is stored. The cache keeps this as an invariant.
- Nothing secure is given out after the end of its signature.
- Every entry with the label insecure has one of the reasons of D11 for its name and type. For D11.2 to D11.4, that rests on a secure derivation too.
- For whole answers, also over aliases and from cached proofs: without the CD flag, only these two reach a client. AD is only set if every set in the answer and authority sections is secure and the client asked for it (D13, D14). A CNAME record that was made is as secure as its DNAME record.
- Answers from cached proofs never rest on an opt-out gap (D15).
- At most 60 checks and 300 hashes for each question.
- An implementation of the crypto trait exists, so none of this is true only for lack of one.
- All of this under the condition that `crypto` is right, until step 4 of the plan.

Not proven, only tested: that valid data is never called bogus, and which server is asked again.

## The cache's own notes

That all servers of a zone failed, and that a name in between lies in a zone, is kept under keys of its own, which no question can reach. So types 0 and 65535 are ordinary types.
