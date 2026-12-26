package lookuptest

// needReports are the frozen cases about root keys, which the program has to
// report.
var needReports = []string{
	"rootkey/a-new-key-is-reported-daily",
	"rootkey/a-trust-anchor-may-be-a-DNSKEY-record",
	"rootkey/an-unreachable-root-is-not-a-key-problem",
	"rootkey/keys-that-fit-no-trust-anchor-are-an-error",
}

// needProgram are the frozen cases about configuration and clients, which lookup leaves to others.
var needProgram = []string{
	"client/EDNS-is-used-as-the-client-asks",
	"client/a-list-of-clients-is-accepted",
	"client/bad-questions-are-refused-without-work",
	"client/clients-may-use-IPv6",
	"client/it-stops-when-told-to",
	"client/large-answers-fit-what-the-client-accepts",
	"client/mistakes-in-the-configuration-are-reported",
	"client/nobody-may-ask-unless-the-configuration-says-so",
	"client/replies-are-never-answered",
	"client/strangers-get-no-answer",
	"client/without-RD-nothing-is-looked-up",
}
