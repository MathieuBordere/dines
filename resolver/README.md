# The resolver

Written in Rattle, by [the plan](../docs/PLAN.md). Its proofs show that the code follows the files in `specs`, which are the formal version of [the rules](../docs/RULES.md).

| Folder | What it is |
|---|---|
| `packet` | Reads and writes messages, compares names, and makes the signed form of records |
| `show` | Prints what `packet` makes of messages, for the next one |
| `packettest` | Go program that tests `packet` |
| `cache` | Remembers answers, failures, referrals and proofs in a fixed number of bytes, by the rules C1 to C11 |
| `storeshow` | Runs steps on the memory of the cache, for the next one |
| `storetest` | Go program that tests that memory |
| `cacheshow` | Runs steps on the whole cache, for the next one |
| `cachetest` | Go program that tests the rules |
| `resolve` | Understands replies, addresses and special names |
| `replyshow` | Prints what `resolve` makes of those, for the next one |
| `replytest` | Go program that tests `resolve` |
| `trust` | Decides which label data gets, and remembers only data whose label is right |
| `lookup` | Finds answers by asking name servers, and validates them, by [this design](lookup/DESIGN.md) |
| `lookupshow` | Runs `lookup` on events, for the next one |
| `lookuptest` | Go tests of `lookup` with simulated time and servers |
| `dnssec` | Judges signatures, keys and proofs that something is missing, by [this design](dnssec/DESIGN.md) |
| `dnssecshow` | Prints what `dnssec` makes of records with toy crypto, for the next one |
| `dnssectest` | Go program that tests `dnssec` |
| `crypto` | Checks RSA, ECDSA and Ed25519 signatures and makes digests, by the rules K1 to K6 |
| `cryptoshow` | Prints what `crypto` makes of keys and signatures, for the next one |
| `cryptotest` | Go program that tests `crypto` |
| `config` | Reads the configuration, by [the design of the program](serve/DESIGN.md) |
| `configshow` | Prints what `config` makes of a text, for the next one |
| `configtest` | Go program that tests `config` |
| `serve` | Decides everything between the sockets and `lookup`: who may ask, replies, TCP connections and the daily check of the root keys, by [this design](serve/DESIGN.md) |
| `resolver` | The program: sockets, clocks, random numbers, signals and the log |
| `resolvertest` | Go tests of the limits of the program, with real connections |
| `compare` | Asks the program and Unbound the same questions on the real internet, and lists where they differ |

## Packets

**Proven:** for every sequence of bytes, `message` ends without a panic and returns exactly what [`specs`](packet/specs) define, or `None` for a damaged packet. That covers P1 and P3 to P6. Whatever `write` gives, those specifications read back as the same message, with nothing after it, which is P2. It only gives `None` if a section has over 65,535 entries, the data of a record is over 65,535 bytes, or an OPT record is misplaced. Names are equal exactly if they only differ in the case of letters (P7). `signed_order` and `signed_form` give exactly the signed form of the specifications, sorted and without duplicates (P8), or `None` if the signature counts too many labels, or if data in lowercase is over 65,535 bytes. The proofs have no axioms.

**Not proven:** that the records given to `signed_order` belong to one set, and that `signed_form` gets its result: that is up to their caller. Neither is that `write` compresses well. It compresses only the owners, by pointing to one of the first 64 ends of names that it wrote. Nor does it limit the size of a packet: that is up to its caller.

**Tested:** the specifications themselves, because a proof can't tell whether they are right. `packettest` makes random messages with every type of record that has names or checks, damages others, and compares with the packet code of the frozen tests. It also has cases for single rules. It checks every byte that `write` gives, and lets the frozen code read those packets. The signed forms are compared with a second version in Go, and with signatures that the frozen code makes.

**Choices that the rules leave open.** The owner approved them on 25 December 2026:

- **A name may have at most 256 labels and pointers in a packet,** its end included. The longest name has 127 labels, so honest packets stay far below that. Without a limit, a packet of 64 KB could cost about 67 million steps, instead of 3 million.
- **DNAME and KX records are checked as well,** though P5 doesn't list them. Both have a name, which may not be compressed.
- **More than one OPT record,** one outside the additional records, or one that the root doesn't own, damages the message (RFC 6891, section 6.1.1).
- **Lists of types in NSEC and NSEC3** must have their windows in rising order, with 1 to 32 bytes each (RFC 4034, section 4.1.2). Zeros at the end of a window are accepted, although senders must leave them out.
- **A6 records** may have any data when read, because P5 doesn't list them. In the signed form the name in them is in lowercase, as RFC 4034 (section 6.2) asks.
- **Outside class IN,** data also stays as it is in the signed form, as for unknown types (RFC 3597, sections 2 and 7).

RFC 3597 (section 4) wants names in the oldest types, such as NS, decompressed in every class. P5 leaves them outside class IN. That is harmless, because nothing of another class is used, remembered or passed on (R4).

## Cache

A `Cache` keeps items under keys in a `Store`. An item has its arrival, lifetime, label, and records as a packet. Each sort of data has keys of its own: answers for a name and type, names that don't exist, unchecked data, failures, referrals, and proofs in the order of names.

### Rules

**Proven:** the functions of `Cache` do exactly what [`specs`](cache/specs/Cache.antt) define, end without a panic, and use no axioms. [`Rules.antt`](cache/proofs/Rules.antt) derives the rules from those contracts:

- **C1:** `answer`, `referral` and `proof` only give what arrived at or before `now`, and whose lifetime isn't over.
- **C2, C3:** no lifetime is longer than any of its records allows, nor than 7 days. That includes the original TTL and the end of a signature. What is missing lives for 3 hours at most and no longer than the SOA record allows, and isn't remembered without one.
- **C4:** failures and failed validation live from 1 second to 5 minutes.
- **C5:** every TTL that is given is the lifetime that is left.
- **C7:** the entries and their index together never need more than the size that `new` got, up to 4 GB.
- **C8:** `add` changes nothing if there is higher data under the same key that is still valid. An answer for a type and a name that doesn't exist have different keys, so `answer` gives the highest of all that is valid.
- **C9, C10:** adding a referral changes no answer, and adding an answer or a proof changes no referral.
- **C11:** data keeps its label. Without CD, `answer` gives no records of bogus or unchecked data, and adding unchecked data changes nothing that it finds.
- **Notes** that the resolver makes for itself are under keys of their own: no question finds them, and no answer changes them.

Also, however long a cache was used, whatever it finds was added under the same key, and names have the same key exactly if they only differ in the case of letters.

**Not proven:** C6, that an answer built from several entries only uses valid ones. Each lookup only gives valid entries, but the resolver has to pass the same `now` to all of them. The caller must also give the right label, and records that belong to the name. That the keys of proofs have the order of names isn't proven either. A mistake there would hide proofs, but the resolver has to check in any case that a proof covers its name.

**Tested:** `cachetest` compares random steps with a model in Go that was written from the rules, and has cases with fixed results for each rule except C6 and C7. In caches that are too small, it checks that whatever they give was added and is still valid. With `-speed`, it measures a cache of 8 MB: about 3 µs for adding an address and as much for finding one, on the computer where it was written.

**Choices that the rules leave open.** The owner approved them on 26 December 2026:

- **Bogus data ranks below all other data, and failures come last.** So a failed validation never hides a valid answer, and the next valid answer replaces it.
- **Bogus data lives by the TTLs of its records, from 1 second to 5 minutes,** and the end of its signature doesn't count. Otherwise data with an expired signature could never be remembered as failed.
- **Unchecked data has a place of its own.** Clients that set CD get the highest rank of both. Unchecked data ranks as insecure, and of equals the checked one comes first.
- **A missing name holds for all types only if it is secure or insecure.** A bogus or unchecked one only counts for the type that was asked. Of equal ranks, what is known of the type itself goes first.
- **A referral lives as long as its shortest record,** the addresses included.
- **Every entry with an NSEC or NSEC3 record lives for 3 hours at most,** also a positive answer that needs one.
- **A proof is only found if it is the last one at or before the name.** If that one is over, an older one before it isn't tried. For NSEC3, the resolver has to look at the end of the zone itself if nothing comes before the name.

### Memory

**Proven:** a `Store` is a list of entries, each with a key and a value, as [`specs`](cache/specs/Store.antt) define.

- `find` gives the newest value for a key, or `None` if there is none.
- `find_before` gives the last key that is at most the given one, in the order of their bytes, with its newest value.
- `add` puts an entry at the end. It drops the oldest entries, and only as many as it has to, for their bytes or for a place in the index. A key that is already in the index needs no new place. It refuses an entry only if it can't fit in an empty store, or if its key is over 65,535 bytes or its value over 4 GB.
- `new` gives an empty store. Of its size, up to 4 GB, a sixteenth is for the index, 4 bytes for each key, and the rest for the entries. Neither part ever needs more.

All of it ends without a panic, and the proofs have no axioms.

**Not proven:** the speed, that the index never moves to a larger block, and what the allocator adds. While it works, `add` also needs a copy of the new entry, and of a key that it drops.

**Tested:** `storetest` compares random steps on stores of many sizes with a plain list, and tries the longest keys and long values. With `-speed`, it measures a store of 16 MB with 40-byte values: about 10 µs for adding one entry and 1 µs for finding one, on the computer where it was written.

## Understanding replies

`said` tells what a reply says about a name: records, an alias, a referral, that the name or type is missing, or nothing useful. `is_reply` compares a reply with its query, `may_ask` judges an address, and `special` a name.

**Proven:** these functions do exactly what [`specs`](resolve/specs) define, end without a panic, and use no axioms. [`Rules.antt`](resolve/proofs/Rules.antt) derives from those contracts:

- **R1,** except addresses and ports: ID, name, type and class match, and the packet is marked as a reply to an ordinary query, with exactly one question.
- **R2, R4:** every record that `said` gives was in the reply, has class IN, and is at or below the zone. Records given as an answer have the name and type that were asked, or are signatures of that type. They only come from a reply without an error, except when an alias itself was asked for.
- **R3:** a referral leads to a zone below the current one, at or above the name. For DS records it is above the name. Its servers are NS records of that zone.
- **R5:** if a DNAME record above the name counts, only that decides where the alias leads.
- **R6:** if `may_ask` allows an address, it is a root server, or it is on no list of forbidden addresses. `::ffff:a.b.c.d` is the same address as `a.b.c.d`.
- **R10:** `special` recognises every name at or below `localhost`, `invalid`, `onion`, or a reverse zone of a private IPv4 network (RFC 6303, section 4.1).

**Not proven here:** what the next part has to do with these results.

**Tested:** `replytest` compares random replies with a model in Go that was written from the rules, and has cases with fixed results for each rule above, among them both ends of every range of addresses. With `-speed`, it measures a reply with 1,300 servers and as many addresses: about 0.6 ms, on the computer where it was written.

**Choices that the rules leave open.** The owner approved them on 26 December 2026:

- **Of a referral, only the first 32 servers get the addresses that came with it.** A packet could name over 1,000 servers and as many addresses, and each pair has to be compared.
- **A DNAME record above the name goes before anything else in the reply,** also before records of the name itself. Of several, the first one counts.
- **An alias counts even if the error code says that the name is missing,** because that code is about the end of the chain (RFC 6604, section 3). Other records contradict an error, and don't count then.
- **Answers count without the AA flag.** Some servers don't set it. DNSSEC vouches for the data of signed zones. For other zones, it is as trustworthy as the server that was asked.
- **A referral without error goes before an SOA record,** if a reply has both.
- **For DS records, a referral to the name itself doesn't count,** because the parent knows them (RFC 4035, section 3.1.4.1).
- **Only codes 0, 3 and 6 are read further.** Any other code, with its high bits from the OPT record, is a failure of the server.

## Sending queries

`Table` keeps the open questions. Each event goes to one of four functions: `ask`, `arrived`, `broken` or `wake`. They return which sockets to close, which queries to send, and which clients get an answer.

**Proven:** these functions end without a panic, do what [`specs`](lookup/specs) say, and use no axioms. [`Rules.antt`](lookup/proofs/Rules.antt) derives from those contracts:

- **R1:** a packet only counts as a reply if it came from port 53 of the address that was asked, over the same protocol, to the socket of that query, and if its content matches as above. A packet that doesn't fit an open UDP query changes nothing at all, and closes no socket.
- **R6, R10:** every query goes to an address that `may_ask` allows, and none asks for a special name.
- **R7:** `next_exchange` decides what servers see. For the first 4 steps of a descent, that is one label more than lies in their zone.
- **R8:** in any run of events, each client that asked either still waits or got exactly one answer. A question ends when its 13 seconds are over and `wake` is called. `next_timer` gives the first time at which a question has to go on, and calling `wake` until it gives `None` ends.
- **R9:** a question never sends more than 150 queries, nor the same one to an address more than 3 times over UDP and 3 times over TCP.
- **N4:** at most 500 questions are open, for at most 4,000 clients together, and each has at most 4 queries open. A question only gives way if there are 500 questions or 4,000 clients, and then only the oldest one, if it is at least 2 seconds old.

Each query has the ID that comes from the random bytes of its event (N3), and one ordinary question. Each answer has the name, type and CD flag of its question.

**Not proven:**

- That an existing answer is found, also if a server wrongly denies a name in between (choice G), and that the records of an insecure answer are what the zone has.
- For R7, that a server's reply showed that a name lies in its zone before it sees more of the name.
- That the cache only gets what `said` gave, and always the time of the question, and that each socket is closed.
- What the caller has to do: give each query a new socket with a random port, pass on every event with the right time, and call `wake` when `next_timer` says so. `serve` gives each client a new number, which is proven there.

**Tested:** `lookuptest` runs the frozen cases and scenarios with simulated time, except those that need the network side, which [`later_test.go`](lookuptest/later_test.go) lists. A listed one that passes is an error too. Its own tests check the times of retries, late replies, servers without EDNS, servers that deny names in between, zones that move, full tables, and 300 random internets with servers that do anything. They also check that every socket is closed, and that a full table still answers what needs no server.

**Speed:** on the computer where it was written, the costliest reply that we measured took 0.1 s of processor time. It has 64 KB and wrong P-256 signatures, and nearly all of that time goes to the 60 checks that a question may cost. A question about 14 zones that send 64 KB each time took 0.3 s. The contract allows 1 second.

**Choices that the rules leave open** are in [the design](lookup/DESIGN.md).

## Validation

The functions of `dnssec` get records, keys and the time, and tell what follows by the rules D1 to D11. They ask no server and remember nothing.

- `keys_hold` tells whether trust anchors or DS records vouch for the keys of a zone (D4, D5).
- `gather` collects the NSEC and NSEC3 records that a zone signed.
- `judge_set`, `judge_name` and `judge_type` tell whether a set of records, or the claim that a name or type is missing, is secure, or insecure because of an opt-out gap (D3, D6 to D10, D11.4).
- `is_unsigned_below` and `is_unknown_below` tell whether a delegation makes data insecure (D11.2, D11.3).

**Proven:** if one of them says that something holds, then it holds by the definitions in [`specs`](dnssec/specs), and they end without a panic. A `Checker` allows at most 60 signatures and digests (D16), and `Hashes` at most 300 hashes. [`Judge.antt`](dnssec/specs/Judge.antt) defines when data is secure or insecure, with the whole chain from a trust anchor. [`Rules.antt`](dnssec/proofs/Rules.antt) derives from that:

- Nothing is secure where the configuration says that nothing is validated (D11.1).
- Every chain begins at a trust anchor.
- Insecure records are always a set for the name and type that they are called insecure for.

The proofs have no axioms. They hold for any crypto that does what the trait `Crypto` says, and the toy in `dnssecshow` shows that this can be implemented.

**Not proven:**

- That valid data is never called bogus.
- That the caller passes the keys of a secure zone, and puts the steps together as `Judge.antt` asks. `trust` does, see below.

**Tested:** `dnssectest` shows records of random zones, some of them damaged or forged, and compares the results with a model in Go that was written from the rules, and with what the zone really has. Undamaged records must prove all that is missing. More questions have signed records that no honest zone has. Cases with fixed results come from RFC 4035 (appendix B), and from each rule and limit. With `-speed`, it measures replies of nearly 64 KB: at most 3 ms for 420 signed NSEC records, on the computer where it was written, without real crypto.

## Labels

Only `trust` can make data that has a label. `lookup` decides what to ask and when to give up, and a mistake there can cost an answer, but can't make a label wrong.

**Proven:** without the CD flag, every answer that isn't a failure is secure or insecure, and [`Paths.antt`](trust/specs/Paths.antt) and [`Right.antt`](trust/specs/Right.antt) say what that means:

- **Secure:** each alias on the way and the data at its end have a complete chain of signatures from a trust anchor, by the formulas of `crypto`. So has each record in the answer and authority sections, apart from signatures, and CNAME records that follow from a secure DNAME record. An NSEC or NSEC3 record in the authority section only has to come from a secure zone at or above its owner, like every proof (D13).
- **Insecure:** at least one step has one of the reasons of D11 or is a local name such as `localhost`, and none is bogus (D14).
- **The cache** only gives answers and unsigned delegations that are right in this sense. Proofs that serve again (D15) promise nothing there, and are checked again each time.

It rests on the settings that the program started with, and on the calendar times that it was given: each check goes by the moment at which its question arrived.

**Not proven:**

- That valid data is never called bogus.
- That a question has only one budget of 60 checks and 300 hashes (D16). It is proven that each budget is kept, and that the one that `lookup` shows for a question never gets more checks.
- That data ends with the signatures of its zone's keys. It ends with its own signatures, and with those of the proofs that came with it.
- That signatures in an answer are valid. They are only passed on.

**Tested:** `lookuptest` has signed zones with NSEC, NSEC3, wildcards and opt-out. In 60 of its worlds, a third of the replies are damaged, forged or belong to another question, and clients only get the truth or SERVFAIL.

## Crypto

`Standard` implements the trait `Crypto` of `dnssec`, for algorithms 5, 7, 8, 10, 13, 14 and 15 and digests 1, 2 and 4.

**Proven:** for all bytes, `fits` says yes exactly if the formulas in [`specs`](crypto/specs) do, and `digest` gives exactly what they define (K1 to K6). That includes every check on lengths, ranges, padding and keys. Both end without a panic. The proofs have no axioms.

**Not proven,** but taken from the standards and the literature:

- That the formulas for adding points really add points, for any two points: Renes, Costello and Batina (2015) for P-256 and P-384, RFC 8032 for Ed25519.
- That the primes and orders of the curves are prime. The specification divides by *y* by multiplying with *y*^(*m* - 2), which is only right for a prime *m*.
- That the number of points on P-256 and P-384 is their order. The formula needs that to work for all points, and so does checking a key only by the equation of its curve.
- That for Ed25519, 2^((*p* - 1) / 4) is a square root of -1, and *d* isn't a square. Decoding needs the first, and that *Z* is never 0 needs the second.

**Tested:** `cryptotest` compares digests and signatures with Go's crypto: right, forged and malformed ones, and numbers at each limit. Go accepts Ed25519 keys that RFC 8032 refuses, so special points are compared with a slow check written for this. With `-wycheproof`, it also downloads and asks 2,306 tests of Project Wycheproof.

**Speed:** the 60 checks that a question may cost take at most 0.2 seconds, for P-384, on the computer where it was written. The contract allows 1 second.

For Ed25519, *k* isn't reduced modulo the order, as in RFC 8032 (section 5.1.7). Go reduces it, so the two can differ for keys with a part of small order. No honest signer makes those.

## Configuration

**Proven:** `read` never panics, whatever the text (O1). If it gives a configuration, then every line is empty, a comment or a known setting, and the settings are exactly those of the lines, or the usual value where none sets it. No setting that may occur once occurs twice, there is a root server, and the port to listen on isn't 0. That goes for who may ask, the root servers, the address to listen on, every switch, and the size of the cache, with the text of addresses as Rattle's library defines it. `holds` tells exactly whether a network has a client: an IPv4 client is only in a network of IPv4, however either is written (N1). The proofs have no axioms.

**Not proven:** that trust anchors and domains say what their text says. For an anchor only its type and class are proven. Neither is that a right text is accepted, or that the reason and line of a mistake are right. Rattle's library doesn't promise that its reader for addresses ends, so nor does `read`.

**Tested:** `configtest` compares with the reader of the frozen tests: on the configurations of all scenarios, on random ones, and on random ones with damage. It lists the few points where ours is stricter. It also has a case for each kind of mistake.

## Serving clients

A `Server` gets events, such as a packet or a piece of a connection, and gives the packets to send. What goes out over TCP waits in its `Stream`. It has no sockets or clocks of its own.

**Proven:** no event makes it panic, and the functions do what [`specs`](serve/specs) define. [`Rules.antt`](serve/proofs/Rules.antt) derives some of the rules from those contracts. The proofs have no axioms.

`step` takes any event. [`Promises.antt`](serve/specs/Promises.antt) says what holds after every series of events, in seven points, and `keeps_promises` in [`Keeping.antt`](serve/proofs/Runs/Keeping.antt) proves it. [The design](../docs/THEOREM.md) explains them. In short:

- **N1, N2:** a stranger gets no packet and no connection, and changes nothing. Neither does a packet that is marked as a reply, or has under 12 bytes.
- **R8:** each question has one reply or waits for it. When `next` has nothing left to do, nobody waits for 13 seconds or longer. It gets there after some calls, as long as the clock stands still, and `next_timer` says when to call it again.
- **Each reply is its own:** it goes to the address or connection that asked, with the ID and question of that client. Its records are what `lookup` found for exactly that question, or it has none. Over TCP, what a client got is always the first part of its replies, one after the other.
- **R6, R9, R10, D16:** each query belongs to a question that was asked before. The queries of one question stay within the limits together, and so do its signature checks.
- **D13:** the AD flag is only set if the answer is secure, the client asked for it, and it didn't set the CD flag.
- **D17 and A2:** `lookup` only gets questions with one name, class IN, the RD flag and a type that a record can have.
- **A4, A5:** without the DO flag nobody gets signatures or proofs that they didn't ask for, and no reply is longer than the client accepts.
- **Numbers never repeat:** no connection, client or query gets a number from 2^62 on, so none is ever used twice. A client gets SERVFAIL if they run out.
- **N4:** there are at most 150 connections and 4,001 clients that wait. A connection has at most 64 open questions, 64 KB that nobody looked at yet, and 256 KB of replies that wait. If there is no place for a new connection, the one that has rested longest gives way. `sweep` closes exactly the connections whose time is over (A8).
- **O2, O3:** a report is only about a key that O2 describes, or keys that O3 describes and that the cache held then, and none is left out. Each comes from a check, and each check reports once at most. After a report, the next check begins at least a day later, or after the calendar went back by more than a day.

**Not proven:**

- That `next` is called in time, on which the 13 seconds depend.
- That every connection gets its turn, and that the first check begins soon.
- That a client gets the records whenever they fit. The contract also allows an empty reply with the TC flag, or SERVFAIL over TCP.
- That the root itself sent the keys that a report about O3 is about.
- That the sockets to close are the right ones.

**Tested:** only as part of the program, see below.

## The program

`resolver` has one loop with `epoll`. It passes each event to `serve` and does what that says. The kernel only keeps some hundred UDP packets, so after each event the program moves them to a queue of its own, with at most 1,024 packets and about 1 MB.

**Proven,** by [this design](resolver/DESIGN.md): after each system call, the calls so far fit a run of the server. So what comes in over UDP and TCP reaches the server as it came, and replies and queries are handed to Linux once, unchanged and for the right address or connection. Only a connection that ends may cut one off. Queries get a random port and a random ID. The program only waits when nothing is left to do. It never panics.

**Not proven:** that Linux takes each reply over UDP, that the program keeps a connection, and that it gets on. The [main README](../README.md#what-isnt-proven) lists what isn't proven of the whole program.

**Tested:** the frozen tests run the whole program, with a simulated internet and calendar. `resolvertest` checks what they don't: the limits for replies, connections, open questions and files (A5 to A8, A11), that every connection gets its turn, the log (A14), and how it starts.

## Comparison with Unbound

`compare` asked both the same 4,111 questions on the real internet on 27 December 2026: 155 about names with unusual or broken DNSSEC, 1,440 about 240 popular domains, and 2,516 about popular `www` names.

- Unbound answered no question that the resolver failed.
- Where only one says that an answer is secure, the reason is known: Ed448, which the contract leaves out; SHA-1 in a DS record, which this Unbound was built without; or an alias that led to another provider.
- Half of the answers for `www` names came within 111 and 102 ms, from Unbound within 95 and 81 ms.

It found two mistakes that no other test had: names in between that servers wrongly deny (choice G), and unsigned zones that sign their data without having keys. `lookuptest` covers both now.

## Speed and memory

Measured on 28 December 2026 on a Ryzen 5 8500G, beside Unbound 1.26.3 from Debian with one thread. Both had 16 MB for their caches (Unbound 5 MB for messages and 11 MB for records) and only used IPv4. The load came from `dnsperf`.

- **From the cache:** the A and AAAA records of 240 popular domains, asked once before. Each server had a core of its own. In three runs of 4 seconds, the resolver gave 121,000 to 122,000 answers per second, and Unbound 152,000 to 166,000. Both validated, and clients asked for signatures.
- **Memory:** 0.8 MB resident after the start, and 4 MB with those domains. After 200,000 different names from a made-up root zone without signatures, more than the cache holds, it was 17 MB. Unbound had 14, 17 and 36 MB.

This is one computer and one kind of load. The comparison above has the times for lookups on the internet.

## Running it

Rattle's repository belongs in `rattle`, beside this one. In this folder, on x86-64 Linux:

```sh
bazel run //packet:packet.dev    # lists the open goals
bazel build //...                # proves
go run ./packettest bazel-bin/show/show
go run ./storetest bazel-bin/storeshow/storeshow
go run ./cachetest bazel-bin/cacheshow/cacheshow
go run ./replytest bazel-bin/replyshow/replyshow
go run ./dnssectest bazel-bin/dnssecshow/dnssecshow
go run ./cryptotest -wycheproof bazel-bin/cryptoshow/cryptoshow
go run ./configtest bazel-bin/configshow/configshow
go test ./lookuptest -show $PWD/bazel-bin/lookupshow/lookupshow
go test ./resolvertest -program $PWD/bazel-bin/resolver/resolver
../test.sh -resolver bazel-bin/resolver/resolver    # the frozen tests
go test ./compare -program $PWD/bazel-bin/resolver/resolver
go run ./compare bazel-bin/resolver/resolver    # asks public name servers; not where the network catches DNS
```
