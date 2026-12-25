# The resolver

Written in Rattle, by [the plan](../docs/PLAN.md). Its proofs show that the code follows the files in `specs`, which are the formal version of [the rules](../docs/RULES.md).

| Folder | What it is |
|---|---|
| `packet` | Reads messages |
| `show` | Prints how `packet` reads messages, for the next one |
| `packettest` | Go program that tests `packet` |

## Packets

**Proven:** for every sequence of bytes, `message` ends without a panic and returns exactly what [`specs`](packet/specs) define, or `None` for a damaged packet. That covers P1 and P3 to P6. The proofs have no axioms.

**Tested:** the specifications themselves, because a proof can't tell whether they are right. `packettest` makes random messages with every type of record that has names or checks, damages others, and compares with the packet code of the frozen tests. It also has cases for single rules.

**Choices that the rules leave open,** for the owner to approve:

- **A name may have at most 256 labels and pointers in a packet,** its end included. The longest name has 127 labels, so honest packets stay far below that. Without a limit, a packet of 64 KB could cost about 67 million steps, instead of 3 million.
- **DNAME and KX records are checked as well,** though P5 doesn't list them. Both have a name, which may not be compressed.
- **More than one OPT record,** one outside the additional records, or one that the root doesn't own, damages the message (RFC 6891, section 6.1.1).
- **Lists of types in NSEC and NSEC3** must have their windows in rising order, with 1 to 32 bytes each (RFC 4034, section 4.1.2). Zeros at the end of a window are accepted, although senders must leave them out.

## Running it

Rattle's repository belongs in `rattle`, beside this one. In this folder, on x86-64 Linux:

```sh
bazel run //packet:packet.dev    # lists the open goals
bazel build //...                # proves
go run ./packettest bazel-bin/show/show
```
