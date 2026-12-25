# The resolver

Written in Rattle, by [the plan](../docs/PLAN.md). Its proofs show that the code follows the files in `specs`, which are the formal version of [the rules](../docs/RULES.md).

| Folder | What it is |
|---|---|
| `packet` | Reads and writes messages, compares names, and makes the signed form of records |
| `show` | Prints what `packet` makes of messages, for the next one |
| `packettest` | Go program that tests `packet` |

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

**Still for the owner to approve:** outside class IN, data also stays as it is in the signed form, as for unknown types (RFC 3597, sections 2 and 7).

RFC 3597 (section 4) wants names in the oldest types, such as NS, decompressed in every class. P5 leaves them outside class IN. That is harmless as long as nothing of another class is used, remembered or passed on.

## Running it

Rattle's repository belongs in `rattle`, beside this one. In this folder, on x86-64 Linux:

```sh
bazel run //packet:packet.dev    # lists the open goals
bazel build //...                # proves
go run ./packettest bazel-bin/show/show
```
