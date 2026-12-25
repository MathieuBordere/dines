# Scenarios

| Directory | Scenarios | Source |
|---|---|---|
| `deckard/` | 162 | [Deckard](https://gitlab.nic.cz/knot/deckard), commit `e51f539570a2ccfd9d32e01281ade6fdbc76d185`, `sets/resolver`, unchanged |
| `unbound/` | 1 | [Unbound](https://github.com/NLnetLabs/unbound), commit `e1a99ed`, `testdata`, unchanged |
| `own/` | 1 | Written for this project |

A scenario is only used if a real resolver passes it through our harness; see
the [test plan](../../docs/TESTPLAN.md). Unbound 1.26.3 and Knot Resolver
5.7.5 are the references.

## Where the references disagree

Knot Resolver passes these and Unbound does not, so they fix a choice for us.
"Proven" means that changing only the named cause makes Unbound pass too.

| Scenario | What Unbound does differently |
|---|---|
| `val_root_ds`, `nsec3_wildcard_no_data_response`, `world_cz_vutbr_www`, `world_mx_nic_www` | Refuses to work until a root server answers its first `. NS` query, which these servers do not. Proven. |
| `iter_minim_a`, `iter_minim_a_nxdomain`, `iter_minim_nonempty` | Hides the full name by asking for A records; these servers only know NS. Proven. |
| `iter_minim_ns` | The same, seen in its queries. |
| `iter_unexpectedrrtype` | Answers SERVFAIL when a server returns the wrong record type. Expected: an empty answer. |
| `val_minimal_expiredsignature` | Accepts signatures for up to a day after they expire. Expected: none. Proven. |
| `val_dname_bogus` | Ignores a forged CNAME and builds the right one from the signed DNAME. Expected: SERVFAIL. Both are safe. |
| `val_dname` | Adds a valid proof that is not needed. |
| `iter_dname_insec` | Returns an endless alias loop as a success. Expected: SERVFAIL. |
| `iter_domain_sale`, `iter_domain_sale_nschange` | Removes NS records from "does not exist" answers. |
| `val_nsec3_cnametocnamewctoposwc` | Leaves out optional NS records. |
| `iter_validate`, `iter_validate_extradata` | Adds addresses of name servers. |
| `iter_lame_nosoa` | Passes on an empty reply from a server that is not responsible for the domain. Expected: SERVFAIL. The scenario itself calls both acceptable. |
| `iter_multiple_A` | Looks up an alias target again, although the first reply had it. This server does not answer the second query. |
| `nsec_aggr_cache`, `nsec3_aggr_cache` | Does not build every possible answer from cached proofs (RFC 8198): not from NSEC3, nor from wildcards. |
| `black_ent` | Gives up after bad signatures from some servers, before finding the good one. |

## DSA

We do not support DSA, so a domain signed only with it counts as unsigned;
`own/dsa_unsigned` checks that. `val_adcopy` has a DSA trust anchor as well, but
its expected answers hold either way.

## Left out

| Scenario | Reason |
|---|---|
| `val_anchor_nx_nosig` | Deckard changed the expected answer to accept an unproven "does not exist" for a domain with its own trust anchor. We use the original from Unbound, which rejects it. |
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
