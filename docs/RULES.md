# Rules

What the resolver guarantees, in plain language. This is a draft for step 2 of the [plan](PLAN.md). The owner approves the rules, because the proofs rely on them and on nothing else. The formal version of each rule comes after the trial of Rattle, when we know what it can express well.

These rules say what must never go wrong. That the resolver finds answers, and is fast enough, is left to the tests. Where the [contract](CONTRACT.md) says more, the contract holds too.

## Decisions

The RFCs and the contract leave these open. The owner approved these choices on 25 December 2026.

1. **NSEC3 records with more than 50 extra hash rounds are ignored,** so what they should prove fails. RFC 9276 (section 3.2) also allows "insecure", but warns that it leaves such domains open to attack. BIND's limit is 50 as well.
2. **RSA exponents have at most 5 bytes,** as in BIND. Longer ones make a check up to hundreds of times slower. 4 bytes would be too few: real keys in the frozen scenarios use 2^32 + 1.
3. **DS records with SHA-1 don't count next to one with SHA-256 or SHA-384** that has a signature algorithm we support, even if no key fits that one. Otherwise the weakest digest decides. RFC 4509 (section 3) recommends this for SHA-256.
4. **Ed25519 uses the stricter of the two equations** that RFC 8032 (section 5.1.7) allows, the one without the factor 8. It is simpler. The two only differ for signatures that no honest signer makes.
5. **Multiplying a point is defined as the plain double-and-add** that the code does. Then the proof doesn't need the group law, at the price of speed. See the [trial](../trial/README.md).
6. **The closest trust anchor decides,** if several apply to a name. RFC 6840 (section 5.10) suggests accepting any that works, but then a broken anchor goes unnoticed. At or below an `insecure-domain` nothing is validated, even if an anchor lies deeper. DS records belong to the parent, so for them only what lies above the name counts.
7. **Limits per question:** 60 signature checks, whatever their result. An honest question needs about 3 for each signed domain on its way. The number is final after the trial's speed measurement.
8. **"Insecure" has two reasons besides the usual ones:** gaps with the opt-out flag, and questions for signatures themselves. See D11.

## Packets

- **P1.** Reading any sequence of bytes ends, never crashes and never looks outside the packet.
- **P2.** Reading a message that the resolver wrote gives the same message back.
- **P3.** A name has labels of 1 to 63 bytes and at most 255 bytes in total (RFC 1035, section 3.1). Any byte may occur in a label.
- **P4.** A compressed name may only point to a place after the header, and earlier in the packet than where that part of the name starts (RFC 1035, section 4.1.4). So loops are impossible.
- **P5.** If any record that the header announces is missing or damaged, the whole message is damaged and nothing in it is used. Bytes after the last record are ignored. Damaged includes data that doesn't fit its type, such as an IPv4 address of 3 bytes. This is checked for A, AAAA, OPT, the DNSSEC types and those of P6. Data is only checked and decompressed in class IN. In other classes it passes through unchanged. OPT is always checked, because its class field holds a size.
- **P6.** Names inside records are only decompressed for the types that RFC 3597 (section 4) lists. All other data passes through unchanged.
- **P7.** Names are equal if they only differ in the case of ASCII letters. Nothing else makes them equal.
- **P8.** The signed form of a set of records follows RFC 4034 (sections 6.2 and 6.3) with the corrections of RFC 6840 (section 5.1): duplicates removed, records sorted, original TTL, and lowercase names, though not inside NSEC. If the signature counts fewer labels than the owner name, the owner becomes `*` followed by that many of its last labels (RFC 4035, section 5.3.2).

## Time and cache

Time is the calendar in whole seconds, at the moment the question arrived.

- **C1.** A record that arrived at time *a* with lifetime *t* is only used while *a* ≤ now < *a* + *t*. If the calendar steps back, newer records don't count, so a wrong clock can't extend them.
- **C2.** The lifetime is the lowest of: the lowest TTL in the set, 7 days, and for signed data also the TTL and original TTL of its signature and the time until the signature expires (RFC 4035, section 5.3.3). A TTL with its highest bit set counts as 0 (RFC 2181, section 8).
- **C3.** Missing names and types: the lowest of the SOA record's TTL, its minimum, the lifetimes of the proof, and 3 hours. Without an SOA record such an answer isn't remembered (RFC 2308, section 5). NSEC and NSEC3 records themselves follow C2 with or without an SOA record, but for at most 3 hours.
- **C4.** Failures: from 1 second to 5 minutes (RFC 9520, section 3.2). The same goes for failed validation.
- **C5.** The TTL in an answer is the lifetime that is left, never more.
- **C6.** An answer built from several records, or from a cached proof, only uses records that are all still valid by C1.
- **C7.** The cache never uses more memory than `cache-bytes`.
- **C8.** Data is ranked: validated, then answers of a zone's own server, then referrals and the addresses that come with them. Lower data never replaces higher data that is still valid (RFC 2181, section 5.4.1).
- **C9.** Referrals and their addresses only serve to find servers. They are never an answer.
- **C10.** A referral lives as long as the parent said. What the child says about itself never extends it, although C8 ranks that higher. So a domain disappears when its parent drops it.
- **C11.** All data keeps its label from the DNSSEC rules below. Bogus data, and data that wasn't checked yet because a client set the CD flag, only reaches clients that set that flag.

"Secure" is a verdict of the moment of validation: the whole chain was valid then. Afterwards only the lifetime of the data itself counts, not that of the keys above it. RFC 4035 works this way too.

## Resolving

- **R1.** A packet only counts as the reply to a query if all of these match: address and port on both sides, ID, name, type and class (RFC 5452, section 9.1). It must also be marked as a reply, be an ordinary query by its opcode, and hold exactly one question. Anything else is skipped, and the query stays open.
- **R2.** From a server that was asked about a zone, only records at or below that zone are used.
- **R3.** A referral only counts if it leads to a zone below the current one, and at or above the name that is looked up.
- **R4.** Of an answer, only the records that were asked for are used, the aliases that lead from the name to them, and the signatures and proofs for these. Only records of class IN are used, remembered or passed on.
- **R5.** An alias that belongs to a DNAME record is worked out by the resolver itself. The server's version is not used (RFC 6672, section 5.3.1).
- **R6.** No query goes to an address that the contract forbids, except to a configured `root-server`. An IPv4 address written as IPv6 is judged as the IPv4 address.
- **R7.** With minimisation on, a server first gets a name with one label more than its zone. It only gets more after it answered that no other zone starts there. Names with very many labels may grow by several labels at a time, to stay within the limits (RFC 9156, section 2.3).
- **R8.** Every accepted question gets exactly one result, within 15 seconds on the monotonic clock.
- **R9.** One question causes at most 150 queries. An address gets the same query at most 3 times over UDP and 3 times over TCP (RFC 9520, section 3.1).
- **R10.** `localhost`, `invalid`, `onion`, the private reverse zones and everything below them never cause a query.

## DNSSEC

Every answer gets one of three labels:

- **Secure:** D1 to D10 prove it. Without the CD flag, the client gets the answer, marked as authentic if D13 allows it.
- **Insecure:** one of the reasons in D11 holds, so nobody has to vouch for it. The client gets the answer without that mark.
- **Bogus:** everything else, also when a limit is reached or a proof is missing. Without the CD flag, the client gets SERVFAIL. When in doubt, it is bogus.

Two terms for a name and a type, from decision 6:

- *The closest trust anchor* is the deepest one at or above the name. Trust anchors with an algorithm or digest that we don't support are ignored everywhere, as if they weren't configured: a frozen scenario requires it (`dsa_unsigned`). For DS records it must be above the name, except at the root.
- *A zone may speak for* them if it is secure and lies at or above the name, with no trust anchor and no `insecure-domain` below the zone that is also at or above the name. For DS records, the zone and those two count only if they are above the name, except at the root.

### Signatures

- **D1.** A signature is valid for a set of records if all of these hold (RFC 4035, section 5.3):
  - owner and class are equal, and it covers this type;
  - it has at most as many labels as the owner name, without counting a leading `*`;
  - the signer may speak for the owner name and this type. For a DNSKEY set, it is the owner name itself;
  - the time is not before its start and not after its end, compared in the circular way of RFC 1982;
  - the zone's key set has a key with its tag and algorithm that is flagged as a zone key, has protocol 3, and isn't revoked (RFC 5011, section 2.1);
  - the signature fits that key and the signed form of the set (P8, K1 to K6).
- **D2.** One valid signature is enough. Others may be wrong or unknown (RFC 6840, sections 5.4 and 5.11).
- **D3.** With fewer labels than the owner name, again without counting a leading `*`, the data came from a wildcard. Then a proof is also needed that the next closer name is missing (D7): the ancestor of the owner, or the owner itself, with one label more than the signature counts (RFC 4035, section 5.3.4; RFC 5155, section 8.8).

RFC 4035 asks that the signer is the very zone that holds the record. D1 also accepts a zone above that which may speak for it. This gives nobody extra power: a parent can replace the keys of its child anyway, unless a trust anchor or `insecure-domain` lies between them, and then it may not speak for the name.

### The chain

- **D4.** A zone is secure if one of the keys in its key set is vouched for, and has signed that key set. Vouched for means: it fits a trust anchor for this zone, or, if there is none, a secure DS record from the parent. Key and signature must meet D1, except that the zone isn't known to be secure yet.
- **D5.** A trust anchor given as a DNSKEY record fits a key if flags, protocol, algorithm and key are all equal. A DS record, also as trust anchor, fits a key if algorithm, tag and digest agree. The digest covers the zone's name and the key record (RFC 4034, section 5.1.4). DS records with an algorithm or digest that we don't support are ignored, and SHA-1 digests as in decision 3. Algorithms 5 and 7 are only supported with `sha1-signatures yes`.
- **D6.** A set of records is secure if it has a valid signature, plus the proof of D3 if it came from a wildcard.

### Proofs that something is missing

NSEC and NSEC3 records only count if they are secure, and signed by a zone that may speak for the name and type that the proof is about. For D11.2, that is the DS set of the delegation. For an NSEC or NSEC3 record that serves as proof, it is enough that its signer is a secure zone at or above its owner, also if a deeper trust anchor or an `insecure-domain` lies there. The zone must still be one that may speak for the name and type that the proof is about. All records of one proof come from the same zone. One that came from a wildcard doesn't count: its signature must count all labels of its owner name, except a leading `*`. The owner name of an NSEC3 record is a hash directly below the zone. NSEC3 records only count with hash 1, flags 0 or 1, and at most 50 extra rounds. They count for nothing if those of one zone in one reply differ in salt or rounds, and one proof never mixes them (RFC 5155, section 8.2).

- **D7.** *A name is missing* if it falls in the gap of a record, or lies below a name that is missing. The gap is:
  - for NSEC, everything after the first name of the record and before the second, in the order of RFC 4034 (section 6.1). If the second isn't after the first, the record is the last of its zone, and everything after the first is in the gap;
  - for NSEC3, the same goes for the hashes, except that they form a circle: in the last record, everything after the first hash *or* before the second is in the gap (RFC 5155, section 3.1.7). With two equal hashes, that is everything but this hash.

  For NSEC there are two more conditions:
  - the second name isn't below the missing name, or else the name exists without records;
  - if the record's own name is above the missing name, it lists no DNAME, and no NS without SOA. Otherwise the name belongs to somebody else (RFC 6840, section 4.1).

  For NSEC3 there is one more: the name in the gap lies directly below the closest encloser, by D8 or, for D3, by the signature. A gap alone proves nothing, since the hashes of names below a delegation fall in gaps of the parent too.
- **D8.** *The closest encloser* is the longest existing ancestor. NSEC shows it by the names around the gap. NSEC3 shows it by a record that matches the ancestor, together with one that has the next closer name in its gap: the ancestor of the name, or the name itself, with one label more. The matching record lists no DNAME, and no NS without SOA (RFC 5155, section 8.3).
- **D9.** *"This name doesn't exist"* is secure if the name is missing, and so is `*` below its closest encloser (RFC 4035, section 5.4; RFC 5155, section 8.4). With NSEC3, only the next closer name and that `*` have to fall in a gap. The name itself may lie below the next closer name.
- **D10.** *"This name has no such type"* is secure in one of these cases (RFC 5155, sections 8.5 to 8.7; RFC 6840, section 4):
  - a record matches the name, and lists neither the type nor CNAME, also if the type is DS (RFC 5155, section 8.6);
  - an NSEC record shows that the name exists without records: D7 holds, except that the second name is below it;
  - the name is missing, and a record matches `*` below its closest encloser and lists neither the type nor CNAME.

  The first case never shows with an NSEC record that NSEC or RRSIG records are missing, since those two bits must be ignored (RFC 4035, section 5.4).

  A matching record with NS but without SOA comes from the parent. It only counts for DS. For DS, a matching record with SOA doesn't count, except at the root.

### Insecure

- **D11.** Data is insecure only for one of these reasons. The first goes before everything else, also before a proof that the data is secure:
  1. The configuration says so: there is no closest trust anchor, or an `insecure-domain` is at or above the name. For DS records it must be above the name.
  2. A zone that may speak for the DS records of a delegation proves that it is unsigned. The delegation lies at or above the name, and below the closest trust anchor. For DS records it must lie above the name. Proven means: a record matches the delegation, with NS and without DS or SOA (RFC 6840, section 4.4). Or the next closer name of the delegation, below a closest encloser by D8, lies in the gap of an NSEC3 record with the opt-out flag (RFC 5155, section 8.9).
  3. In the same place there is a secure DS set, but all its records use algorithms or digests that we don't support (RFC 6840, section 5.2).
  4. The next closer name lies in such an opt-out gap, below a closest encloser by D8 or, for a wildcard answer, by the signature. An unsigned delegation may hide there, so what follows from it is never secure (RFC 5155, sections 8.6 and 9.2). The rest of the proof must still hold:
     - for a wildcard answer, the signature of the set itself (D1);
     - for a missing name, also that `*` below the closest encloser is missing (D9), or else it is bogus (`val_nsec3_b1_nameerror_nowc`);
     - for a missing type, nothing more, whatever the type: a frozen scenario requires it (`val_nsec3_optout_ad`).
  5. The data is a set of RRSIG records, in the answer to a question for that type. Nobody signs those (RFC 4035, section 2.2). Any other answer to such a question, like an alias, a missing name or a missing type, needs its proof as usual.
- **D12.** Missing signatures alone never make data insecure. Nor does a server that fails, a proof that is too costly, or a limit that is reached.

### Answers

- **D13.** The AD flag is only set if the answer is secure, with every record set in the answer and authority sections, and the client asked for it with the AD or DO flag (RFC 4035, section 3.2.3; RFC 6840, section 5.8). An alias worked out from a secure DNAME counts as secure. So does an NSEC or NSEC3 record that may serve as proof, also if a deeper trust anchor or an `insecure-domain` lies at its owner.
- **D14.** With aliases, the weakest step decides: one bogus step makes the answer bogus, and one insecure step makes it insecure (RFC 6672, section 5.3.3).
- **D15.** Cached proofs may answer other questions, by the same rules D3 and D7 to D10. A cached wildcard may do so too. They must not rest on an opt-out gap (RFC 8198, section 5.2).
- **D16.** One question costs at most 60 signature checks, whatever the key tags. Aliases and retries count together.
- **D17.** A question for all types at once (ANY) gets NOTIMP, and nothing is looked up for it.

## Crypto

- **K1.** SHA-1, SHA-256, SHA-384 and SHA-512 give the results of FIPS 180-4.
- **K2.** An RSA key is accepted if its modulus has 512 to 4096 bits, 1024 or more for algorithm 10, and is odd. The exponent is odd, at least 3, below the modulus and at most 5 bytes. Neither starts with a zero byte (RFC 3110, section 2; RFC 8017, section 3.1).
- **K3.** An RSA signature is valid if it has exactly the length of the modulus, is a number below it, and gives exactly the whole padded digest (RFC 8017, section 8.2.2). The padding is built and compared, never searched through.
- **K4.** An ECDSA key is two coordinates below the prime, of a point on the curve. The lengths are exact: 64 bytes for P-256, 96 for P-384 (RFC 6605, section 4).
- **K5.** An ECDSA signature is valid if it has the same exact length, both numbers are from 1 up to the order minus 1, and the formula of FIPS 186-5 holds. For each valid signature (r, s), (r, order - s) is valid too. That is harmless here, since nothing relies on a signature being unique.
- **K6.** An Ed25519 key has 32 bytes and a signature 64. Both points must decode strictly by RFC 8032 (section 5.1.3), so a coordinate that isn't below the prime is refused, and so is an *x* of 0 with the sign bit set. S is below the order, and [S]B = R + [k]A holds. Keys of small order are not refused: the RFC doesn't ask for it, and only the domain's owner could publish one.
- **K7.** The key tag follows RFC 4034 (appendix B). It only narrows the choice, and proves nothing.

## Network and operation

- **N1.** A client whose address isn't in an `allow` network never gets a reply, not even an error. An IPv4 address written as IPv6 counts as the IPv4 address.
- **N2.** A packet that is marked as a reply never gets a reply.
- **N3.** The ID of each query, and its port for UDP, come from the kernel's random generator, and are chosen anew for each one.
- **N4.** The numbers of open connections, questions and queries have fixed limits. When one is reached, that never changes an answer to something less secure. If there is no place for a new question, the oldest one gives way with SERVFAIL if it is over 2 seconds old. Otherwise the new one gets SERVFAIL. A question that needs no server needs no place either.
- **O1.** No configuration file crashes the program. Each mistake that the contract names stops it with an error.
- **O2.** An unknown root key is reported once a day if it is in the secure key set of the root, meets the demands of D1 for a key, is flagged as a key-signing key, and no trust anchor covers it.
- **O3.** If the root answers with a key set and none of its keys fits a trust anchor, that is reported once a day. A root that can't be reached, or that answers with an error, is not reported.

## Still to be worked out

- Which connection or packet of a client gives way when a limit of N4 is reached.
- The assumptions about Linux, the processor and Rattle that the final theorem lists.
