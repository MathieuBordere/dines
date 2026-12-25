// Package dnstest is the test kit for the resolver: a DNS message codec, a
// parser for Deckard scenario files, a simulated internet and a runner.
//
// It shares no code with the resolver on purpose. A parsing bug present in both
// would cancel out and stay invisible, so the resolver must not import this
// package either.
package dnstest
