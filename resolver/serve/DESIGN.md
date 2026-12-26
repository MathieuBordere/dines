# Design: the program

How the parts become a program that serves clients, for the rules N1 to N4, O1 to O3, D13 and D17. The owner approved it on 26 December 2026.

## Crates

| Crate | What it does | Proofs |
|---|---|---|
| `config` | Turns the text of the configuration into settings, or into a mistake with its line | Ends without a panic on any text (O1) |
| `serve` | Everything between the sockets and `lookup`: who may ask, replies, TCP streams, limits, the daily check | The rules, see below |
| `resolver` | Sockets, clocks, random numbers, signals and the log. It decides nothing. | No undefined behaviour |

`serve` works like `lookup`: an event goes in, and actions come out. Events are a packet or a piece of a stream from a client or server, a connection that opened or broke, and the time. Actions are packets to send, sockets to open or close, and lines for the log. One loop in `resolver` handles one event after the other, with `epoll`, as in the trial.

## Choices

**Clients**

- **A1.** A packet from outside the `allow` networks is dropped, and such a TCP connection is closed at once. Neither counts for a limit (N1).
- **A2.** No reply at all goes to packets under 12 bytes and to anything marked as a reply, also if it is damaged (N2). Otherwise the first line that fits decides:

  | Question | Reply |
  |---|---|
  | Damaged, or with two OPT records | FORMERR, with the ID but without a question |
  | EDNS version above 0 | BADVERS, with version 0 |
  | Another opcode | NOTIMP |
  | Not exactly one question, or for type OPT | FORMERR |
  | A zone transfer, ANY, or another type from 128 to 255 | NOTIMP |
  | A class other than IN, or without the RD flag | REFUSED |

  Without RD, a client only wants what is in the cache. Unbound refuses that by default too, because it shows what others asked.
- **A3.** A reply repeats the ID, the question with its upper and lower case, and the RD and CD flags. QR and RA are set, and AA never. It has an OPT record only if the question had one, with version 0, the same DO flag and our size of 1,232 bytes.
- **A4.** Without the DO flag, RRSIG, NSEC and NSEC3 records are left out, except in the answer section if the question asks for that type (RFC 4035, section 3.2.1). AD is set if the answer is secure and the question had DO or AD.
- **A5.** Over UDP a reply has at most the size that the client accepts, but at least 512 and at most 1,472 bytes over IPv4 and 1,452 over IPv6. That is what Ethernet carries in one packet; clients are in the local network. If what is left after A4 doesn't fit, it goes out with TC and without records, so that nobody uses half an answer. Over TCP the limit is 65,535 bytes. If that isn't enough, the reply is SERVFAIL.

**TCP from clients**

- **A6.** At most 150 connections. If there are more, the one without open questions that has been idle longest gives way. If all are busy, the new one is closed.
- **A7.** A connection has at most 64 open questions, because a router may send those of a whole home over one. Nothing more is read from it until one is answered, or while over 64 KB of replies wait. Replies go out as soon as they are ready, in any order (RFC 7766, section 6.2.1.1).
- **A8.** A connection is closed if it has no open question and brought no whole question for 30 seconds, or if the client takes nothing of a waiting reply for 10 seconds. So is one with a question over 4,096 bytes, or with over 256 KB of replies that wait.

**Name servers**

- **A9.** Each UDP query gets a socket of its own, bound to a random port from 1024 to 65535 and connected to the server, so the kernel drops packets from others. The port comes from the kernel's random generator and not from the number that gives the ID (N3). If ten ports are taken, the kernel picks one.
- **A10.** A socket that can't be opened, or on which the kernel reports an error, counts as a broken connection to that server. `lookup` then goes on with the next one.
- **A11.** Up to 2,000 queries are open at once, so the program needs a limit of 2,200 open files. Rattle can read that limit, but not raise it. If it is lower, the program warns at the start and opens fewer queries. More than that count as broken (A10), so a busy moment gives SERVFAIL. Clients and listeners always keep their 200 files.

**Time and root keys**

- **A12.** It waits for at most 1 second, so it notices jumps of the calendar in time. After each wait it reads both clocks once, and then handles at most 64 events. After each event it moves UDP packets of clients from the kernel to a queue of its own, with at most 1,024 packets and about 1 MB. The kernel only keeps some hundred, and they would get lost while signatures are checked. Every 5 seconds it gives memory that it doesn't use back to the system, with `std::alloc::release_kept`.
- **A13.** The keys of the root are checked at the start, and again 24 hours after each check that had a result. After a failure it tries again an hour later. If the calendar goes back by more than a day, it checks at once. This is an ordinary question to `lookup`, without a client, so clients never wait for it.
  - Secure: each key that O2 describes is reported. A key counts as covered if a trust anchor for the root fits it (D5).
  - Failed: `lookup` gets one more function, which gives the keys of the root that it refused in the last 5 minutes. They are in the cache as bogus. It reads only that entry, because keys that a client got without validation may be old. If there are some and none fits a trust anchor, that is reported (O3). Else nothing is, since the root can't be reached or only its signatures are wrong.
  - Without a usable trust anchor for the root there is no check.
- **A14.** The log has one line per event on standard output, as `level=… event=…`. Besides the two that the contract fixes: start, stop, mistakes in the configuration, too few open files, and a warning if nothing is validated. Questions of clients are never logged.

**Configuration**

- **A15.** A key that isn't repeatable may occur once. Bits of a network behind its prefix are ignored. A trust anchor is written as in a zone file, on one line: with an optional TTL and class, spaces within the digest or key, and a number or name for the algorithm. The frozen scenarios use all of these. A DNSKEY record of a known algorithm has to be one that a zone can use. A digest of the wrong length is no mistake, because a frozen scenario has one and expects SERVFAIL. An anchor with an unknown algorithm or digest type is ignored, as the contract says.
- **A16.** `cache-bytes` is from 1 MB to 4 GB, the most that the cache can use, and 32 MB without it.

**Stopping**

- **A17.** After SIGTERM it exits at once with status 0. Open questions get no answer, because clients ask again elsewhere.

## What will be proven

- **N1, N2:** bytes only go to a client that `allow` covers, and never in answer to a reply. An IPv4 address written as IPv6 counts as IPv4. A stranger never takes a place from a client.
- **Each question gets at most one reply, and it is its own:** the ID, name, type and address are those of the client that asked, and the records are what `lookup` found for that question. This uses R8.
- **D13, D14, C11:** AD is only set if the answer is secure and the client asked for it. Without the CD flag, the records are secure or insecure by the promise of `trust`.
- **A4, A5:** without DO, a client gets no signatures or proofs that it didn't ask for, and no reply is over its limit.
- **D17 and A2:** such questions never reach `lookup`.
- **N3:** each query has the ID that its random number gives. That the port is random is only visible in `resolver`.
- **N4:** the limits of A6, A7 and A8 always hold.
- **O1:** no text makes `config` panic, and settings only come from a text without a mistake that it knows.
- **O2, O3:** only what they describe is reported, so never a revoked, a zone-signing or a known key, and a key at most once in 24 hours of the calendar, unless the calendar went back by more than a day.

**Not proven:** that `resolver` passes on every event and does every action, that it never runs out of memory, speed, and that the text of the configuration means what its author thinks. The frozen tests run the whole program and cover these.

## Known limit

If `listen` is `0.0.0.0` or `[::]` on a host with several addresses, a UDP reply may leave from another address than the question went to, and the client ignores it. Rattle's library has no call to choose it. Listening on one address avoids this, and the documentation will say so.

## Order

1. `config`, with a Go program that compares it with the frozen reader of the test suite.
2. `serve`, with proofs.
3. `resolver`, and then all frozen tests with `./test.sh`, also those that `lookuptest` leaves out.
4. Two risks get measured as soon as the program runs: how much memory stays in use (the contract allows 32 MB for 60 MB of answers), and 20,000 cached answers in 15 seconds.

The whole-program theorem (step 5 of the [plan](../../docs/PLAN.md)) comes after this.

## What the trial of this design showed

A proven Rattle program can open a TCP connection without waiting for it: with the raw system calls `socket` and `connect`, and one `unsafe` line that gives the descriptor an owner. Everything else uses the standard library.
