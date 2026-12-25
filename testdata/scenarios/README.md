# Scenarios

| Directory | Scenarios | Source |
|---|---|---|
| `deckard/` | 130 | [Deckard](https://gitlab.nic.cz/knot/deckard), commit `e51f539570a2ccfd9d32e01281ade6fdbc76d185`, `sets/resolver`, unchanged |
| `unbound/` | 1 | [Unbound](https://github.com/NLnetLabs/unbound), commit `e1a99ed`, `testdata`, unchanged |
| `own/` | 1 | Written for this project |

A scenario is only used if a real resolver passes it through our harness, and
if it follows from the RFCs or the contract, not from the habits of one resolver;
see the [test plan](../../docs/TESTPLAN.md). Unbound 1.26.3 and Knot Resolver
5.7.5 are the references.

The harness changes three things, because the scripts are written for a few
resolvers and leave out what others may need:

- If a scenario has no answer for the name servers of the root, its root servers
  still give one. Resolvers may ask for these before anything else (RFC 8109).
  For the same reason, the servers of the first step answer from the start.
- Final answers always have the AA flag; most scripts forget it.
- All scenarios run with `qname-minimisation no`, because most have no reply to
  partial names. The cases in `resolve` check minimisation.

## DSA

We do not support DSA, so a domain signed only with it counts as unsigned;
`own/dsa_unsigned` checks that. `val_adcopy` has a DSA trust anchor as well, but
its expected answers hold either way.

## Left out

| Scenario | Reason |
|---|---|
| `val_anchor_nx_nosig` | Deckard changed the expected answer to accept an unproven "does not exist" for a domain with its own trust anchor. We use the original from Unbound, which rejects it. |
| `iter_minim_a`, `iter_minim_a_nxdomain`, `iter_minim_nonempty`, `iter_minim_ns` | Only accept partial names with type NS, but RFC 9156 allows any type. Replaced by `resolve/servers-learn-only-their-part-of-a-name`. |
| `iter_pcnamech`, `iter_pcnamechrec` | Overlapping ranges keep the failing server working, so they test nothing; with that repaired, both references fail. Replaced by `resolve/a-server-that-stops-working-is-replaced-by-another`. |
| `val_nsec3_cnametocnamewctoposwc` | Demands optional NS records in one answer and forbids them in the next. Wildcards are covered by `proof`. |
| `val_dname_bogus`, `val_dname` | Demand one of several safe answers, and forbid a valid extra proof. Replaced by the DNAME cases in `resolve`. |
| `val_iter_high` | Demands an insecure answer for costly NSEC3 proofs, but RFC 9276 also allows SERVFAIL. Replaced by `attack/costly-NSEC3-proof`. |
| `iter_domain_sale`, `iter_domain_sale_nschange` | Demand optional NS records. `attack/ghost-domain` covers a changed delegation. |
| `iter_validate`, `iter_validate_extradata` | Forbid optional addresses of name servers. |
| `iter_multiple_A` | Forbids looking up the target of an alias again. |
| `iter_unexpectedrrtype` | Demands one of two valid answers. Replaced by `resolve/records-of-another-type-are-not-passed-on`. |
| `iter_lame_nosoa`, `iter_lame_noaa` | The first demands one of two answers that it calls acceptable itself; the second does not check which server is asked. Replaced by `resolve/a-server-that-is-not-responsible-is-skipped`. |
| `black_data`, `black_dnskey`, `black_ds`, `black_ent`, `black_prime` | Even the good server sends some records with a wrong signature, so a resolver may reject its replies. Replaced by the `resolve/wrong-signatures-…` cases. |
| `iter_dname_insec` | Demands records in a SERVFAIL answer. Replaced by the DNAME cases in `resolve`. |
| `val_root_ds`, `nsec3_wildcard_no_data_response`, `world_cz_vutbr_www`, `world_mx_nic_www` | Have no signed reply for the name servers of the root, although a resolver may ask for them first and validate the reply. Replaced by `resolve/the-root-has-no-DS-record` and `resolve/aliases-between-signed-and-unsigned-domains`; `val_nsec3_b1_nameerror` covers the NSEC3 proof. |
| `val_ta_sentinel_insecure` | Has no referral, so a resolver must guess where the unsigned domain begins. Unsigned domains are covered by many others. |
| `iter_hint_lame`, `iter_reclame_one`, `iter_reclame_two` | Are about servers that never set the AA flag. Whether to trust those is up to the resolver. |
| `val_positive_nosigs` | Signed with DSA. Replaced by `attack/signatures-stripped`. |
| `val_secds_nosig` | Signed with DSA. Replaced by `attack/signatures-stripped`. |
| `val_faildnskey` | Signed with DSA. Replaced by `proof/keys-that-cannot-be-fetched`. |
| `val_nokeyprime` | Signed with DSA. Replaced by `proof/a-root-without-keys`. |
| `val_deleg_nons` | Signed with DSA. Replaced by `proof/NSEC-a-proof-without-NS`. |
| `val_nsec3_nods_badsig` | Signed with DSA. Replaced by `proof/NSEC3-a-proof-with-a-bad-signature`. |
| `val_nsec3_nods_soa` | Signed with DSA. Replaced by `proof/NSEC3-a-proof-from-the-child`. |
| `val_nsec3_entnodata_optout_badopt` | Signed with DSA. Replaced by `proof/NSEC3-a-span-without-opt-out`. |
| `fwd_val_cname_sibling` | needs a feature that is out of scope: forwarding |
| `iter_cycle_noh` | needs a feature that is out of scope: switching off glue checks |
| `iter_minmaxttl` | needs a feature that is out of scope: configurable TTL limits |
| `iter_nottl` | needs a feature that is out of scope: configurable TTL limits |
| `module_dns64` | needs a feature that is out of scope: Knot Resolver modules |
| `module_hint_static` | needs a feature that is out of scope: Knot Resolver modules |
| `module_policy_deny_all` | needs a feature that is out of scope: Knot Resolver modules |
| `module_policy_deny_suff_comm` | needs a feature that is out of scope: Knot Resolver modules |
| `module_policy_deny_suff_patt` | needs a feature that is out of scope: Knot Resolver modules |
| `module_policy_drop` | needs a feature that is out of scope: Knot Resolver modules |
| `module_policy_forward` | needs a feature that is out of scope: Knot Resolver modules |
| `module_policy_pass_deny` | needs a feature that is out of scope: Knot Resolver modules |
| `module_policy_tc` | needs a feature that is out of scope: Knot Resolver modules |
| `module_renumber` | needs a feature that is out of scope: Knot Resolver modules |
| `module_workarounds_disable_0x20` | needs a feature that is out of scope: Knot Resolver modules |
| `nsec_name_error_response` | needs a feature that is out of scope: servers on loopback addresses |
| `nsec_name_error_response-part2` | needs a feature that is out of scope: servers on loopback addresses |
| `nsec_no_data_response` | needs a feature that is out of scope: servers on loopback addresses |
| `val_nsec3_optout_ns_ad` | needs a feature that is out of scope: switching off glue checks |
| `val_ta_sentinel` | needs a feature that is out of scope: switching off glue checks |
