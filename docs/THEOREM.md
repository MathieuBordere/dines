# Design: the theorem about the whole program

Step 5 of the [plan](PLAN.md): one theorem that joins the parts, with a list of all it still assumes. The owner approved it on 26 December 2026, with the choices T1 to T8 below. **The theorem is proven** up to the sockets: [`Promises.antt`](../resolver/serve/specs/Promises.antt) states it, and [`Runs.antt`](../resolver/serve/specs/Runs.antt) says what a run is. The second theorem, about `main`, isn't started.

That each part is proven doesn't say that they fit together. For example, `serve` proves that a reply is what `lookup` found, and `lookup` that each question ends in time. That each *client* gets a reply in time follows from neither alone.

## What it says

Take any configuration that `config::read` accepts, and any finite series of events: packets, pieces of streams, connections that open or break, and timers. They may hold anything, come in any order, and come from an attacker. Then:

1. **Who gets a reply.** Each reply belongs to one question that came earlier, and goes to where that came from: the same address over UDP, the same connection over TCP. That address is in an `allow` network, and the question wasn't marked as a reply. No question gets two replies. (N1, N2)
2. **What is in it.** The ID and question of the client, and what was found for exactly that name and type, or one of the errors of A2 in [`serve`'s design](../resolver/serve/DESIGN.md). (D17, R8)
3. **What the labels mean.** With the AD flag, there is a complete chain of valid signatures from a trust anchor in the settings to the data. If the client didn't set the CD flag, what it gets is secure, or insecure for a reason of D11, or a local name such as `localhost`. Bogus data only gives SERVFAIL. Each check went by the calendar time of an event of this run. A question starts with 60 signature checks and never gets more. (C11, D1 to D14, D16)
4. **When it comes.** Each question that was accepted has its reply within 13 seconds, unless its connection is gone. This holds if `next` is called until it has nothing left, at the times that `next_timer` gives. That can't go on forever while the clock stands still. Over TCP, the time starts when `next` takes the question: a connection with 64 open questions, or over 64 KB that the client didn't take yet, has to wait. (R8)
5. **What goes out.** Queries only go to addresses that may be asked, never about a special name, at most 150 for one question and the same one at most 3 times over UDP and 3 times over TCP, and with an ID from the random number of their event. The question was asked before its first query. Over UDP, a packet that doesn't fit an open query changes nothing at all, and nothing goes out. (R1, R6, R9, R10, N3)
6. **Limits.** At most 500 questions, 4,000 clients that wait for them and 150 connections are open, and the cache's memory stays within `cache-bytes`, without what the allocator adds. (N4, C7)
7. **Reports.** Unknown root keys, and a root whose keys fit no anchor, are only reported if a check found that, once for each check. After a report, the next check starts at least a day later, or after the calendar went back by more than a day. (O2, O3)

## How it is stated

- `Step` says what one event may do to a `Server`: state before, event, state after, actions. One function, `Server::step`, takes any event and promises its `Step`, so the event in the theorem is the one that the code got.
- `Run` is a chain of steps from `Server::new`, with all events and actions so far.
- The theorem says of every `Run` that the seven points hold for its events and actions. It takes 370 lines to say what is promised, on top of the formal rules that the parts have already.
- Each entry of the history has the cache as it was then, because reports are about that.
- `Happens` is any property of calendar times that holds at each event with a question. With "was the time of an event of this run", the theorem says that each signature was checked at such a time.

It is an ordinary theorem, checked like all others, without axioms.

## What had to change first

| Gap | Change |
|---|---|
| `Server` promises nothing about queries, strange packets or the cache's size | Pass on what `lookup::Table` and `Cache` promise |
| `Server` has ten functions, one for each sort of event | `step` in front of them, which the loop calls |
| Nothing says that a question keeps its one budget of checks (D16), though the code makes only one | Promise in `trust` and `lookup` that it never grows |
| Nothing links the clients that wait in `serve` to the questions in `lookup` | An invariant of `Desk`: they are the same clients, apart from the daily check, which has no client |
| `Server` doesn't promise which settings and which cache a report went by | Pass on `IsChecked`, which `Desk` has already |
| Numbers of clients, connections and queries are only *assumed* not to repeat | Stop handing them out at 2^62, which nobody reaches. Then it is proven. |

Only the last changes what a user could notice. A million numbers a second would last 146,000 years.

## The sockets

The theorem above ends at `Server`. The loop around it, about 990 lines in `resolver`, is only tested: it could still send a reply to the wrong client, or panic.

**This can be proven too.** Rattle's contracts can speak of the list of all system calls that a program made. I tried it with a small program that sends UDP packets back. It is proven that each `sendto` answers an earlier `recvfrom`, with the same bytes and address, and Rattle carries this down to the executable. It refused three wrong versions: a shortened packet, another address, and one packet too many.

So a second theorem could be about `main` itself: *after every system call of the program, all bytes that it sent are a reply to a client by points 1 to 3, a query by point 5, or a line of the log, and it never panics.*

- The standard library's sockets promise nothing about system calls, so `resolver` would make those calls directly.
- TCP is harder. Linux gives a closed connection's number to the next one, so the claim has to follow which connection a number means. Reads and writes also split the bytes anywhere. I haven't tried this.
- In `main`, the label's meaning has to be fixed before the clock is read. So there it says "valid at some moment", and only the first theorem says at which moments.

## What stays assumed

- **The rules** and their formal version say what the RFCs mean.
- **Cryptography:** nobody can forge signatures or find two inputs with the same hash. The proofs only show that signatures are *checked* as the standards say. That the formulas for curves add points is taken from the literature.
- **The configuration** has the right trust anchors. It is proven what `config::read` accepts, but for an anchor only its type and class.
- **The clocks** are right.
- **Rattle:** AnTT's kernel, the step from source to its intermediate form, the contracts of the standard library, the models of Linux and the processor, and the known holes that its `docs/THREAT_MODEL.md` lists.
- **Linux and the hardware** do what those models say.
- **Without the second theorem, also the loop:** it passes on each packet with its true sender and the time of the clocks, takes new random numbers from the kernel, gives each query its own socket and a random port, sends what `Server` returns to where it says, and calls `next` in time.

## What it doesn't say

The [main README](../README.md#what-isnt-proven) has the whole list, with why and whether tests cover it. The main points:

- That an existing answer is found, that valid data is never called bogus, or that an answer that fits is sent whole. SERVFAIL, or the flag to ask again over TCP, is always allowed.
- That an insecure answer is what its zone has. Nobody can know that.
- How fast it is, or that it has enough memory. Running out of memory or stack ends the program.
- That data ends with the signatures of the keys above it. It does end with its own.
- That signatures which are passed on to a client are valid. The client checks them itself.
- That servers only see more of a name after they showed that it lies in their zone (R7).
- That each connection gets its turn, or that the socket of each finished query is closed.
- That data from the cache hasn't expired. That is only proven for the cache itself, with the time that it is given.
- That reading the configuration ends, or that a right one is accepted.
- That the root itself sent the keys that a report is about. It is proven that the cache holds them as failed.

## Choices

- **T1.** The seven points above are the theorem.
- **T2.** Time is stated as 13 seconds *if the loop calls `next` in time*. The contract's 15 seconds leave 2 for the loop, and stay tested.
- **T3.** The statement goes into `resolver/serve/specs`, where other crates can use it, and its proof into `resolver/serve/proofs`.
- **T4.** At number 2^62, `Server` refuses new clients and connections, and `lookup` new questions, instead of starting again at 0.
- **T5.** D16's single budget is part of the theorem.
- **T6.** The second theorem, about `main`, comes after the first, and in two stages. First: no panics, all of UDP, and no connection to a server that may not be asked. Then the owner decides about what goes over TCP connections, which is much harder. I recommend the first stage, because the loop is the largest part of our own code that is only tested, and a mistake there breaks points 1 to 5.
- **T7.** If a point turns out to be false or unprovable, work on it stops and the owner decides. It isn't weakened quietly.
- **T8.** Afterwards, [one list in the main README](../README.md#what-isnt-proven) says all that isn't proven, for the whole program: each item with why, and whether a test covers it. The lists of the parts agree with it.

**Changed while proving it**, and not approved yet:

- **Point 7** said "the next check *with a report* starts a day later". That is false in one corner: a report, a check without a result a day later, then the calendar goes back by a few hours, then a check with a report. Now the point is about the next check of any kind, which is what the program ensures.
- **Point 3** said "one question costs at most 60 checks". The theorem only sees that at most 60 are left. That this never grows is proven for each step, and each check in `Checker`.
- **Point 4** had an exception for replies that fit in no packet. There are none.

## Effort

Guesses, at the measured speed of 35 lines a minute with all checks:

| | Lines of specifications and proofs | Hours |
|---|---|---|
| First theorem | 1,700 to 2,700 | 1 to 1.5 |
| Second theorem, first stage, with new code for the sockets | 2,000 to 3,500 | 1 to 2 |
| Second theorem, TCP | Unknown until the first stage is done | |
| Reviews | | 0.5 |
