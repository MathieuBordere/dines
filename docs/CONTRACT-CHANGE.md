# Proposal: bring the contract in line with recent RFCs

**Status:** reviewed, waiting for the owner. Nothing frozen has changed yet. The owner has to approve this first, because it changes the contract, the harness and some test cases.

## Why

The [contract](CONTRACT.md) differs from newer RFCs in four places. For the last three, a resolver could already follow the RFC, since the contract only sets looser limits. The first is a real conflict: the frozen tests demand what RFC 9905 tells operators not to do.

## The changes to the contract

| | Now | New | Source |
|---|---|---|---|
| Signatures with RSA and SHA-1 (algorithms 5 and 7) | Always validated | Only with the new setting `sha1-signatures yes`. Without it they are unsupported | RFC 9905, section 2 |
| Data that failed validation is kept | At most 1 hour | At most 5 minutes | RFC 9520, sections 3.2 and 3.4 |
| Missing names and types are kept | At most 1 day | At most 3 hours | RFC 9077, section 3.4; RFC 2308, section 5 |
| RSA keys with SHA-512 (algorithm 10) | From 512 bits | From 1024 bits | RFC 5702, section 2.2 |

New text for the table of settings:

> | `sha1-signatures` | `yes` to validate signatures of algorithms 5 and 7 (RFC 9905) | `no` |

**What "unsupported" means** follows from the contract as it is: DS records for these algorithms are ignored. A domain with only such records counts as unsigned. If it also has a supported one, it needs a valid signature of that kind. Trust anchors for these algorithms are ignored too, and are not a mistake in the configuration, as the frozen scenario `own/dsa_unsigned` already requires for DSA.

**What stays:** SHA-1 as a *digest* in DS records, which RFC 9904 (section 3) still recommends validating, and SHA-1 in NSEC3, which has no other hash.

## Why a setting, and not just remove SHA-1

- RFC 9905 asks for both: software must keep supporting these signatures, but operators must not rely on them.
- Of the 98 imported and own scenarios with signatures, 57 use algorithm 5 or 7, and 49 have a trust anchor with one. In 44, some expected answer is authenticated or refused. Most of them test proofs, such as NSEC3 and wildcards, and only happen to be signed this way. Without SHA-1 they would test little or nothing.

The price is one more setting, and code for SHA-1 signatures that normally isn't used. SHA-1 itself is needed anyway, for NSEC3 and DS records.

## The changes to the tests

1. The harness knows the new setting. It turns it on for all scenarios, whose files stay byte for byte the same, and for the two cases about algorithms 5 and 7.
2. Three new cases, all without the setting:
   - `algorithm/SHA-1-signatures-do-not-count-unless-the-configuration-says-so`: a correctly signed domain gets an answer that isn't marked as authenticated, and a forged record with a wrong signature is passed on without that mark, as for any unsigned domain.
   - `algorithm/a-SHA-1-signature-does-not-replace-a-supported-one`: the parent promises a SHA-1 key and a supported one, but the domain only signs with SHA-1. The answer is SERVFAIL.
   - `algorithm/a-trust-anchor-for-SHA-1-signatures-is-ignored-unless-the-configuration-says-so`: with only such an anchor, for a key that the root doesn't have, answers arrive without the mark.
3. A new deliberate mistake, `validate-sha1`, which all three have to catch. The second also has to catch the existing `accept-bogus`.
4. `client/mistakes-in-the-configuration-are-reported` also tries `sha1-signatures maybe`, which is refused, and `sha1-signatures no`, which is accepted.
5. `cache/a-repaired-signature-is-noticed` waits 301 seconds instead of 61 minutes.
6. `cache/missing-names-are-forgotten-within-a-day` waits 3 hours and 1 minute instead of 25 hours, and gets the name `…-within-three-hours`.
7. The container image gets a second build of Unbound, with its own option `--disable-sha1`. Neither reference can switch SHA-1 off while running.
8. The test plan, the checksums and the CI check move to the new tag.

There is no new test for short RSA/SHA-512 keys.

## Known weak spots

- **Only Unbound checks the three new cases and the 3-hour case.** Knot Resolver has no option for SHA-1, and keeps missing names longer. These become exceptions, which the test plan allows if the other reference passes.
- **The special build of Unbound also loses SHA-1 digests.** It is therefore an extra variant of Unbound. A test counts as passed if any variant passes, as is already the case for the two we have. So this variant could hide a mistake in a later test that needs SHA-1 digests. The present tests for them pass on Knot Resolver too.

## Trial

The test changes were tried on a copy of the repository, on ARM. [CONTRACT-CHANGE.patch](CONTRACT-CHANGE.patch) is exactly what ran there. It leaves out the texts of the contract and the test plan, the checksums and the CI check.

- **Whole suite on both references:** passed, with 573 passes and 35 skipped exceptions: 17 for Unbound, 18 for Knot Resolver.
- **Deliberate mistakes:** all 136 were caught, and all 113 controls without a mistake passed.
- **SHA-1 signatures off:** the first and third new case pass only on the special build of Unbound. The two normal variants fail them, as they should. The second also passes on the strict variant, which demands a signature for every promised algorithm.
- **5 minutes:** both references already meet this limit.
- **3 hours:** Unbound meets it, Knot Resolver doesn't.

Not done yet: a run on x86-64.

## Settled in the review

- **Off by default, without a warning per domain.** Otherwise anybody could fill the log.
- **3 hours for all missing names and types.** RFC 2308 calls one to three hours sensible for all of them, and Unbound keeps them for at most 1 hour by default.
- **5 minutes as a hard limit** for data that failed validation, although RFC 9520 only gives it as guidance. Both references meet it.
- **The scenarios hide nothing.** None of the 132 expects algorithm 5 or 7 to be unsupported. DSA and an unknown algorithm test that.

## If approved

Make the changes, let both references pass on ARM and x86-64, run all deliberate mistakes, and freeze everything again with a new checksum file and the tag `tests-frozen-2`. The old tag stays. Decisions 1, 2, 3 and 6 in the [rules](RULES.md) then disappear.
