//go:build linux

package main

import (
	"fmt"
	"strings"
)

// references are the resolvers that check the tests themselves. Each passes a
// test if it does so with any of its settings.
var references = []struct {
	name     string
	settings []string
}{
	{"Unbound", []string{"reference unbound", "reference unbound-strict"}},
	{"Knot", []string{"reference knot"}},
}

// exceptions are tests that a reference fails, with what it does wrong there by
// the RFCs or by docs/CONTRACT.md. Every other test must pass on both, so that no
// test demands the habits of one resolver.
var exceptions = map[string]map[string]string{
	"Unbound": {
		"scenario/nsec_aggr_cache":                               "does not deny names from cached wildcard proofs (RFC 8198)",
		"scenario/nsec3_aggr_cache":                              "does not deny names from cached NSEC3 proofs (RFC 8198)",
		"scenario/black_ent":                                     "gives up after bad signatures from some servers, before it finds the good one",
		"scenario/iter_dname_insec":                              "returns an endless alias loop as a success",
		"scenario/val_minimal_expiredsignature":                  "accepts signatures for up to a day after they expire",
		"cache/signatures-limit-the-lifetime":                    "returns a TTL that outlives the signature",
		"resolve/the-second-of-two-root-servers-is-dead":         "often takes longer than 15 seconds",
		"attack/reply-with-another-ID":                           "often takes longer than 15 seconds",
		"attack/silent-servers":                                  "often takes longer than 15 seconds",
		"attack/referral-to-a-crowd-of-silent-addresses":         "often takes longer than 15 seconds",
		"attack/referral-to-a-crowd-of-names-in-a-silent-domain": "often takes longer than 15 seconds",
		"transport/broken-TCP-replies-fail-quickly":              "often takes longer than 15 seconds",
		"transport/broken-TCP-replies-fail-quickly-over-IPv6":    "often takes longer than 15 seconds",
		"transport/unanswered-queries-leave-nothing-behind":      "often takes longer than 15 seconds",
		"transport/timeouts-survive-a-clock-that-steps-back":     "often takes longer than 15 seconds",
		"attack/malformed-replies":                               "takes longer than 15 seconds, and may accept an address of 3 bytes",
		"attack/endless-referrals":                               "often follows them for 120 queries or more",
		"attack/NSEC3-proof-with-many-salts":                     "sends over 150 queries",
	},
	"Knot": {
		"scenario/dsa_unsigned":                                           "rejects the domain instead of treating it as unsigned (RFC 4035, section 5.2)",
		"scenario/val_anchor_nx_nosig":                                    "accepts an unproven denial for a domain with its own trust anchor",
		"proof/NSEC3-a-proof-with-unknown-flags":                          "accepts it, against RFC 5155, section 8.2",
		"attack/signed-by-a-child-for-its-parent":                         "says SERVFAIL, but includes the forged record",
		"attack/name-servers-inside-the-home-network":                     "has no setting to avoid them",
		"attack/name-servers-inside-the-home-network-over-IPv6":           "has no setting to avoid them",
		"client/EDNS-is-used-as-the-client-asks":                          "ignores the EDNS version",
		"client/bad-questions-are-refused-without-work":                   "answers NOTIFY and UPDATE like a query",
		"cache/TTL-0-is-not-reused":                                       "keeps the record for some seconds",
		"cache/missing-names-are-remembered-for-the-SOA-minimum":          "keeps the denial for longer",
		"cache/a-dead-zone-is-not-asked-for-every-question":               "asks again for every question",
		"transport/forgeries-before-the-real-reply-are-skipped":           "gives up after a packet with a cut-off header",
		"transport/forgeries-before-the-real-reply-are-skipped-over-IPv6": "gives up after a packet with a cut-off header",
		"rootkey/an-unreachable-root-is-not-a-key-problem":                "does not recover in time",
	},
}

// checkOnReferences runs a test on all references. They choose servers and
// ports at random, so one failure means little.
func checkOnReferences(t test, verbose bool) bool {
	passed := 0
	for _, r := range references {
		if reason, ok := exceptions[r.name][t.name]; ok {
			fmt.Printf("skip %s (%s: %s)\n", t.name, r.name, reason)
			continue
		}
		good := false
		for _, program := range r.settings {
			if good = attempt(t, program, 3, verbose, func() error { return play(t.setup(), strings.Fields(program)) }); good {
				break
			}
		}
		if !good {
			return false
		}
		passed++
	}
	return passed > 0
}
