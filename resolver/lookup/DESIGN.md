# Design: finding answers

How `lookup` works, for the rules R1 and R6 to R10. How it validates is in [the design of `dnssec`](../dnssec/DESIGN.md), choices N to Y. The owner approved the choices A to M and the details at the end on 26 December 2026.

An event goes in: a question, a packet, a broken connection, or the time for which a timer was set. A new state and a list of actions come out: sockets to close, queries to send, and answers for clients. Each event brings the monotonic time, the calendar, and random bytes from the kernel. Nothing here opens a socket, reads a clock or waits, so the proofs and the tests see everything.

## Layers

1. **Exchange:** one name and type, at the servers of one zone. Several queries for it may be open.
2. **Descent:** from the closest zone that the cache knows down to the name, with minimal names and referrals. For DS records it starts above the name.
3. **Question:** follows aliases, and has a stack of descents. The last one is worked on; those before it wait for the address of a server. All its queries pass one log, which enforces R6, R9 and R10. Keys and DS records that validation needs are goals of the same question, with descents of their own.
4. **Table:** the open questions by name, type and CD flag, with their clients.

## Choices

- **A.** A question fails 13 seconds after it arrived. Clients that join share its deadline.
- **B.** The next address gets its turn after 0.5 s, in later rounds after 1 s and 2.5 s. Earlier queries stay open, so late replies count: at most 4 per question, and one per address. IPv4 and IPv6 take turns. TCP gets 3 s.
- **C.** Addresses go in random order. Those that timed out or broke off TCP in the last minute go last, and at most 256 of them are remembered. Errors such as REFUSED aren't, because an address can serve other zones well.
- **D.** An explicit error, a referral that doesn't lead down, or an empty reply without AA rules the address out for this exchange. An empty reply with AA counts as a missing type, but isn't remembered. Damaged or strange packets are skipped.
- **E.** A question has at most 150 queries, 20 referrals per name, 16 aliases, and 10 lookups for addresses of servers, at most 4 deep. A server is skipped if it is being looked up already, or lies in the zone that it serves and came without an address.
- **F.** For names in between, type A is asked. Each descent makes 4 steps of one label, then 6 that share the rest, and then sends the full name. An alias or address of a name in between is ignored.
- **G.** A missing name in between ends the lookup.
- **H.** After one round without success, servers without an address are looked up, before the second round.
- **I.** Queries have EDNS with DO and a size of 1,232 bytes. After FORMERR they go out without it, within the 3 times of R9. A truncated reply over TCP is a failure.
- **J.** Failures are remembered for 10 s, but not if the table was full.
- **K.** At most 500 questions are open, and 4,000 clients wait. When full, the oldest question gets SERVFAIL if it is over 2 s old, otherwise the new one does. A question that can be answered without a server needs no place, so it always gets its answer.
- **L.** If all servers of a remembered referral fail, the zone above is asked again, at most once per zone every 10 s.
- **M.** If another question is asking the same servers for the same, this one waits for that once, and then looks in the cache.

## Details that came up while building

- An empty reply with AA that names servers of a zone outside the current one rules the server out. It doesn't know the name.
- If a server's own zone gives other addresses for it than the zone above did, those from above go one round later.
- Records that differ only in their TTL are given once (RFC 2181, section 5). Each is compared with the first 256, which bounds the work.
- A question fails if what its aliases brought no longer fits in one message of 64 KB. Without this, a long chain with many signatures would fill the memory.
- That the servers of a zone answered for a name in between is noted for an hour. Only this note saves asking them again, because other data of the name may come from a zone that starts there (R7).
- Such notes are in the cache under keys of their own, which no question can reach.
- A question for type CNAME ends at the record that is made from a DNAME record (RFC 6672, section 3.1).
- If a server has no IPv4 address that may be asked, its IPv6 address is looked up. An alias of a server's name isn't followed, because it may not have one (RFC 2181, section 10.3).
- A question that has more to do goes on 1 ms later, not in the same moment. So calling `wake` until it gives `None` always ends.

## Details that came up with validation

The owner hasn't seen these yet.

- A negative answer whose SOA record isn't signed well is bogus, even if its proofs are right.
- A question looks for at most 60 sets of keys and DS records. A reply that needs more counts as bogus.
- The limit of choice E on depth counts lookups of servers' addresses, and not those for keys and DS records.
- The addresses of servers aren't validated. A wrong one only leads to data that is validated itself.
- That a delegation is unsigned is remembered for up to 3 hours, so names below it need no further proofs.

**Open:** if an NSEC record lies at an `insecure-domain`, or at a deeper trust anchor, the zone above may use it as a proof, but may not speak for that name. By a strict reading of D13, such a record isn't secure, so a client gets the answer with AD and the record's signature, but without the record. The proof isn't reused either. The owner decides whether D13 means to allow it.
