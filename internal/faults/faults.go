// Package faults lists deliberate mistakes that the tests must catch. The
// reference command makes them; the harness checks that they are noticed.
package faults

// Fault is a mistake in an otherwise good resolver.
type Fault struct {
	Name string
	Base string // The reference resolver that passes the case without the fault.
	Case string // The name of the case that must fail.
}

// None is the name of the control: everything a fault needs, but no mistake.
const None = "none"

// All lists the faults.
var All = []Fault{
	{"tcp-single-read", "unbound", "client/TCP-queries-may-arrive-in-pieces"},
	{"tcp-single-query", "unbound", "client/one-TCP-connection-carries-several-queries"},
	{"tcp-serial", "unbound", "client/idle-connections-do-not-block-others"},
	{"tcp-refused", "unbound", "client/UDP-and-TCP-give-the-same-answer"},
	{"no-truncation", "unbound", "client/large-answers-fit-what-the-client-accepts"},
	{"always-edns", "unbound", "client/EDNS-is-used-as-the-client-asks"},
	{"echo-options", "unbound", "client/EDNS-is-used-as-the-client-asks"},
	{"any-edns-version", "unbound", "client/EDNS-is-used-as-the-client-asks"},
	{"lower-case", "unbound", "client/headers-and-signatures-match-the-question"},
	{"always-authentic", "unbound", "client/headers-and-signatures-match-the-question"},
	{"always-signatures", "unbound", "client/headers-and-signatures-match-the-question"},
	{"always-recurse", "unbound", "client/without-RD-nothing-is-looked-up"},
	{"serve-strangers", "unbound", "client/strangers-get-no-answer"},
	{"refuse-strangers-aloud", "unbound", "client/strangers-get-no-answer"},
	{"first-network-only", "unbound", "client/a-list-of-clients-is-accepted"},
	{"any-opcode", "unbound", "client/bad-questions-are-refused-without-work"},
	{"answer-replies", "unbound", "client/replies-are-never-answered"},
	{"crash-on-garbage", "unbound", "client/damaged-packets-do-no-harm"},
	{"leak-special-names", "unbound", "client/special-names-stay-at-home"},
	{"ignore-bad-settings", "unbound", "client/mistakes-in-the-configuration-are-reported"},
	{"needs-network-at-start", "unbound", "client/it-starts-before-the-network-does"},
	{"ignore-sigterm", "unbound", "client/it-stops-when-told-to"},
	{"exit-status", "unbound", "client/it-stops-when-told-to"},

	{"drop-unknown-types", "unbound", "format/all-record-types-keep-their-data"},
	{"printable-names", "unbound", "format/names-may-hold-any-byte-and-be-long"},
	{"short-names", "unbound", "format/names-may-hold-any-byte-and-be-long"},
	{"raw-pointers", "unbound", "format/compressed-data-is-understood"},

	{"keep-forever", "unbound", "cache/answers-are-reused-until-they-expire"},
	{"keep-forever", "unbound", "cache/missing-names-are-remembered-for-the-SOA-minimum"},
	{"keep-at-least-a-minute", "unbound", "cache/TTL-0-is-not-reused"},
	{"keep-nothing", "unbound", "cache/answers-are-reused-until-they-expire"},
	{"keep-nothing", "unbound", "cache/names-match-in-any-case"},
	{"keep-nothing", "unbound", "cache/missing-types-are-remembered-per-type"},
	{"keep-missing-for-days", "unbound", "cache/missing-names-are-forgotten-within-a-day"},
	{"keep-bogus-for-days", "unbound", "cache/a-repaired-signature-is-noticed"},
	{"unlimited-cache", "unbound", "cache/memory-stays-bounded"},

	{"accept-bogus", "unbound", "proof/NSEC-a-proof-with-a-bad-signature"},
	{"accept-bogus", "unbound", "proof/NSEC3-a-proof-with-a-bad-signature"},
	{"accept-bogus", "unbound", "proof/NSEC-a-proof-without-NS"},
	{"accept-bogus", "unbound", "proof/NSEC3-a-proof-without-NS"},
	{"accept-bogus", "unbound", "proof/NSEC-a-proof-from-the-child"},
	{"accept-bogus", "unbound", "proof/NSEC3-a-proof-from-the-child"},
	{"accept-bogus", "unbound", "proof/NSEC3-a-span-without-opt-out"},
	{"accept-bogus", "unbound", "proof/keys-that-cannot-be-fetched"},
	{"accept-bogus", "unbound", "proof/a-root-without-keys"},
	{"demand-signatures", "unbound", "proof/NSEC-a-genuine-proof"},
	{"demand-signatures", "unbound", "proof/NSEC3-a-genuine-proof"},
	{"demand-signatures", "unbound", "proof/NSEC3-a-genuine-opt-out"},

	{"warn-once", "unbound", "rootkey/a-new-key-is-reported-daily"},
	{"warn-hourly", "unbound", "rootkey/a-new-key-is-reported-daily"},
	{"warn-forever", "unbound", "rootkey/a-new-key-is-reported-daily"},
	{"warn-wrong-tag", "unbound", "rootkey/a-new-key-is-reported-daily"},
	{"warn-about-any-key", "unbound", "rootkey/known-and-revoked-keys-are-not-reported"},
	{"warn-unverified", "unbound", "rootkey/keys-that-fit-no-trust-anchor-are-an-error"},
	{"warn-when-unreachable", "unbound", "rootkey/an-unreachable-root-is-not-a-key-problem"},

	{"any-sender", "unbound", "transport/replies-from-elsewhere-are-ignored"},
	{"tcp-one-segment", "unbound", "transport/truncated-replies-are-fetched-over-TCP-in-any-pieces"},
	{"tcp-32k", "unbound", "transport/large-replies-arrive-whole"},
	{"ask-tenfold", "unbound", "load/identical-questions-are-asked-once"},
	{"few-ports", "unbound", "transport/source-ports-are-unpredictable"},
	{"leak-files", "knot", "transport/unanswered-queries-leave-nothing-behind"},

	{"one-at-a-time", "unbound", "load/a-silent-domain-does-not-hold-up-others"},
	{"mix-up", "unbound", "load/answers-do-not-get-mixed-up"},
	{"slow", "unbound", "load/known-answers-come-fast"},
}
