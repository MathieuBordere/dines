# Scenarios left out

From [Deckard](https://gitlab.nic.cz/knot/deckard) at commit `e51f539570a2ccfd9d32e01281ade6fdbc76d185`,
directory `sets/resolver`. The other scenarios there are in `deckard/`, unchanged.

A scenario is only used if a real resolver passes it through our runner; see
`internal/dnstest/crosscheck`. "Not confirmed" means that Unbound 1.26.3 did not.

| Scenario | Reason |
|---|---|
| `black_ent` | uses DSA, which is not supported |
| `fwd_val_cname_sibling` | needs a feature that is out of scope: forwarding |
| `iter_cycle_noh` | needs a feature that is out of scope: switching off glue checks |
| `iter_dname_insec` | not confirmed: Unbound gives a different answer |
| `iter_domain_sale` | not confirmed: Unbound gives a different answer |
| `iter_domain_sale_nschange` | not confirmed: Unbound gives a different answer |
| `iter_lame_nosoa` | not confirmed: Unbound gives a different answer |
| `iter_minim_a` | not confirmed: Unbound gives a different answer |
| `iter_minim_a_nxdomain` | not confirmed: Unbound gives a different answer |
| `iter_minim_nonempty` | not confirmed: Unbound gives a different answer |
| `iter_minim_ns` | not confirmed: Unbound gives a different answer |
| `iter_minmaxttl` | needs a feature that is out of scope: configurable TTL limits |
| `iter_multiple_A` | not confirmed: Unbound gives a different answer |
| `iter_nottl` | needs a feature that is out of scope: configurable TTL limits |
| `iter_unexpectedrrtype` | not confirmed: Unbound gives a different answer |
| `iter_validate` | not confirmed: Unbound gives a different answer |
| `iter_validate_extradata` | not confirmed: Unbound gives a different answer |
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
| `nsec3_aggr_cache` | not confirmed: Unbound gives a different answer |
| `nsec3_wildcard_no_data_response` | not confirmed: Unbound gives a different answer |
| `nsec_aggr_cache` | not confirmed: Unbound gives a different answer |
| `nsec_name_error_response` | needs a feature that is out of scope: servers on loopback addresses |
| `nsec_name_error_response-part2` | needs a feature that is out of scope: servers on loopback addresses |
| `nsec_no_data_response` | needs a feature that is out of scope: servers on loopback addresses |
| `val_anchor_nx_nosig` | uses DSA, which is not supported |
| `val_deleg_nons` | uses DSA, which is not supported |
| `val_dname` | not confirmed: Unbound gives a different answer |
| `val_dname_bogus` | not confirmed: Unbound gives a different answer |
| `val_faildnskey` | uses DSA, which is not supported |
| `val_minimal_expiredsignature` | not confirmed: Unbound gives a different answer |
| `val_nokeyprime` | uses DSA, which is not supported |
| `val_nsec3_cnametocnamewctoposwc` | not confirmed: Unbound gives a different answer |
| `val_nsec3_entnodata_optout_badopt` | uses DSA, which is not supported |
| `val_nsec3_nods_badsig` | uses DSA, which is not supported |
| `val_nsec3_nods_soa` | uses DSA, which is not supported |
| `val_nsec3_optout_ns_ad` | needs a feature that is out of scope: switching off glue checks |
| `val_positive_nosigs` | uses DSA, which is not supported |
| `val_root_ds` | not confirmed: Unbound gives a different answer |
| `val_secds_nosig` | uses DSA, which is not supported |
| `val_ta_sentinel` | needs a feature that is out of scope: switching off glue checks |
| `world_cz_vutbr_www` | not confirmed: Unbound gives a different answer |
| `world_mx_nic_www` | not confirmed: Unbound gives a different answer |
