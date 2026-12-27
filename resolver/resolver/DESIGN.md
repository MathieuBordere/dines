# Design: the theorem about `main`

The second theorem of [THEOREM.md](../../docs/THEOREM.md), first stage (T6): the loop around the sockets. The owner approved it on 26 December 2026, with the choices M1 to M6 below. **It is proven**, without open goals or axioms.

The first theorem says what a run of `Server` does, whatever happens. This one ties that run to the outside: **after each system call of the program, there is a run of `Server` whose events and actions are the calls so far.** So the seven points hold for what really came in and went out.

## What it says

After each system call that returned, either the program is still starting and sent nothing but lines of the log, or there is a run for which all of this holds:

1. **Settings.** They are what `config::read` made of the bytes of the file that the first argument names. The listening sockets are bound to its `listen` address.
2. **Questions over UDP.** The packets that the run got are exactly those that `recvfrom` gave on the listening socket: same bytes, same sender, same order. None is lost, changed or made up. At most 1,024 still wait for their turn.
3. **Replies over UDP.** What `sendto` sent on that socket are exactly the replies of the run: none twice, whole, to its address. Those that the program is about to send may still be missing, but none is whenever it waits.
4. **Queries over UDP.** Each goes out at most once, unchanged, to the address that the run gave and port 53, over a new socket that sends nothing else. That was bound to port 1024 + r mod 64,512 for a random r, or to any port that Linux chose if ten such ports were refused. A query that isn't sent is reported to the run as failed.
5. **What servers reply over UDP.** The run only gets such a packet if `recvfrom` gave it on the socket of that query, from the address and port that were asked, and the socket wasn't closed in between.
6. **Every `connect`**, over UDP or TCP, is for one query of the run, and goes to its address and port 53.
7. **Time and chance.** Each event has the latest time that the monotonic clock showed so far, in milliseconds, and the second that the calendar showed last. Its random number is 8 bytes from the kernel, used for nothing else, not even for a port. (N3)
8. **Waiting.** The program only waits, for more than 0 ms, if `next` had just nothing left, and never past `next_timer`. So whenever it waits, nobody has waited for 13 seconds since `Server` got the question. (R8)
9. **Warnings about root keys** in the log are those of the run, in the same order. No other line looks like one. (O2, O3)
10. **Nothing else.** The program makes no system calls but those on a short list. Whatever else it sends goes over a TCP socket or to standard output.
11. **The seven points** of the first theorem hold for this run.

And it never panics.

## What it doesn't say

- **What goes over TCP** is the second stage. Until then the run may have events about connections that never happened. The seven points hold anyway, but "the client" of a reply over TCP, and "the server said so" for data over TCP, are only as true as the tested code. The latter also reaches clients over UDP, through the cache. Signatures still protect signed zones.
- That the program gets on: Linux may let a call wait, and a program that is always busy never waits. So this is no promise that a reply comes, only that nobody waits too long whenever the program is idle.
- That Linux delivers what is sent, writes all of a line, or tells of all that came in. A packet for which it gives no internet address as its sender is dropped.
- That each query is tried. A program that reports all of them as failed would pass.
- That the socket of each finished query is closed, or that sockets have the right options.
- At which moment a signature was valid: only that it was at some moment. Only the first theorem says which. The settings of the proof are fixed before the clocks are read.
- What the other lines in the log say, or that somebody reads them.
- That the program starts, or ends after SIGTERM. While it starts, the claim doesn't yet say that the address it listens on is the one in the file.
- When a query counts as failed after it was sent. The run may hear that at any time.
- That each random number is worth something. No number is drawn before the last one is used, for a port or by an event. But a program that dislikes one could waste it on an event in which nothing happens.
- Which descriptors get closed: `close` is always allowed, and the claim then forgets the use of that number, but for 0, 1 and 2. [`Standard.antt`](proofs/Standard.antt) shows that those never become anything else. Descriptors from 4,096 on are refused, and the one for signals isn't followed, because the program only gives it to `epoll`.
- Rattle's own calls for memory. They aren't in its list of calls.

## The trial

A program of 140 lines around the real `Server`: it reads the configuration, gets packets and sends replies, over IPv4 and IPv6. It leaves out queries, connections and clocks, and gets its socket and the configuration from outside.

- **Proven**, without open goals or axioms: points 2, 3 and 11, and that it never panics. The strict build takes half a minute.
- It ran, and answered a question for `localhost`.
- Three planted mistakes were refused: a reply sent twice, a shortened one, and one to another port.
- It took 500 lines of specifications and proofs.
- The first theorem reaches `main` through a function that does nothing, and whose contract is that theorem.

## What changed in the code

| Change | Why |
|---|---|
| `resolver` makes the system calls for sockets, files and clocks itself, through the wrappers in `std::os::linux` | The library's own types promise nothing about their calls |
| Queries over UDP name their address in `sendto`. The socket stays connected to the same one. | Then the call itself shows where the query goes. Tried: Linux still keeps strangers out, and still reports a closed port. |
| Epoll gets the socket before the query is sent | Otherwise a query can go out and then count as failed, if epoll refuses |
| `perform` handles the events that follow from failed queries in their order | If it took the last one first, replies and warnings could go out in another order than in the run |
| The program compares the sender of a server's packet, address and port, with what it asked | Linux does that already, but Rattle's model doesn't say so |
| A new socket with the number of one that is still open is refused, and not closed, because that would close the other one | Linux never does that, but Rattle's model doesn't say so. Checking it saves an assumption. |
| The time never goes back: the later of the last two readings counts | The same, for the monotonic clock |
| Before it waits, the program asks `next` once more | The 13 seconds are proven for the moment when `next` finds nothing, and the loop still sweeps and writes after that. |
| Each line of the log is built first, and then written | So the claim can speak of whole lines |

Nothing of this is visible to the tests: all 304 frozen tests and `resolvertest` pass.

## How it is stated

The design was to compare lists: all packets that came in with all packets of the run. What is proven is one **story** instead, which says the same and more, because it also fixes the order:

- [`Ledgers.antt`](specs/Ledgers.antt) lists the system calls that the program may make. A ledger holds what is known after some calls: the use of each descriptor, the clocks, the packets that the server didn't get yet, and what it wants to be sent or logged. For each call, `Allowed` says when it may happen and how it changes the ledger. For example, `sendto` on the listening socket is only allowed for the first reply in the ledger, and removes it.
- [`Stories.antt`](specs/Stories.antt) puts the calls and the steps of the server in one order. A step is only allowed with what the ledger has: its first packet, its clocks, and the random number that was drawn last and not used yet. `epoll_wait` with a time above 0 is only allowed when nothing is left.
- `Claim` is the theorem: after each call, there is a story of exactly the calls so far, and the first theorem holds for its run. Before the server is there, the calls are only those of the start.
- [`Hubs.antt`](specs/Hubs.antt) isn't part of the claim. It says what the functions of `hub.rt` promise to each other.
- [`Guarantee.antt`](proofs/Guarantee.antt) pins what the verdict about the executable says: this claim after each call, and no panics.

In the code, [`hub.rt`](src/hub.rt) holds the server and the ledger, and makes nearly all calls that matter. The loop in `shell.rt` can only go through it, so it can order things badly, but can't break the claim.

## Choices

- **M1.** The eleven points are the theorem.
- **M2.** What Linux surely does, but Rattle's model doesn't say, is checked by the program and not assumed.
- **M3.** Point 8 is about each wait, not about each reply, because a claim about system calls can't say that something will happen.
- **M4.** TCP comes after this stage, and the owner decides about it then. The trial suggests that it is easier than I thought: the first theorem already deals with bytes that arrive in pieces, and the numbers of sockets have to be followed for UDP anyway. I haven't tried it.
- **M5.** If a point turns out to be false or unprovable, work on it stops and the owner decides.
- **M6.** Afterwards, the list in the main README is brought up to date.

## Effort

The guess was 3,500 to 6,000 lines of specifications and proofs, and 2 to 3 hours with the reviews. It took about 5,000 lines, for 1,950 lines of code with contracts, and about 1 hour and 15 minutes with two reviews.

## Second stage: TCP

**This is a proposal.** Nothing of it is built or tried yet. It ties each connection of the run to its socket, so that the claim covers all that the program sends to the network.

### What it would say

Points 1 to 9 and 11 stay. New are:

12. **Connections of clients.** Each connection of the run is one that `accept4` gave on the listening socket, from the address that this call named. Two connections of the run never share one. Nothing is read from a connection that the run refused, and nothing is sent to it. (N1)
13. **Questions over TCP.** For each connection, the run got exactly the bytes that `read` gave on its socket, in the same order. It only hears that the client sends nothing more if `read` gave 0 bytes.
14. **Replies over TCP.** What Linux took by `sendto` on that socket is exactly what the run wrote to this connection. By the first theorem, that is its replies in their order, each with its length in front, and nothing else. Only the last one may be cut off, until the client takes the rest or the connection ends. Whenever the program waits, all that is left for a client was offered to Linux since the last reply was added, and Linux didn't take all of it.
15. **Queries over TCP.** Over the socket that was connected for a query goes only this query, with its length in front, at most once. It may be cut off if the connection fails.
16. **What servers reply over TCP.** The run only gets a message if it is the next whole one in the bytes that `read` gave on the socket of that query, and the socket wasn't closed in between.

Point 10 would then say: whatever else the program sends goes to standard output.

Right after an `accept4`, `read` or `sendto` for a client, the run may not know yet what it gave. It has to get that before any other event and before the next call of any kind.

Then "the client" of a reply and "the server said so" are true for TCP too, as far as Linux keeps connections apart.

### What it still wouldn't say

- That the program keeps a connection. It could hang up on any client or server at any time, or count any query as failed.
- That each connection is accepted, or that all bytes and messages that came in are read and passed on. Those that are passed on are the next ones, so none is left out in the middle.
- That a query over TCP is sent soon after its connection stands.
- All the rest of the list above, but its first item.

### What would change in the code

| Change | Why |
|---|---|
| The hub reads from a client, writes to it or accepts it, and tells the server at once, in one method each | So nothing can come in between |
| The hub keeps the bytes of connections to name servers, and `upstream.rt` goes | The claim is about them |
| Messages of a name server are taken from these bytes one by one, and not collected first. More is only read when no whole one is left. | So the next message is always the first in the ledger, and at most 64 KB and one piece wait |
| Before it waits, the program checks that each client with bytes left was offered all of them. If not, it only looks for events and goes on. | The end of point 14. The loop offers them already, but the proof would have to follow it through the loop. |

Nothing of this should be visible from outside. All frozen tests run again.

### How it would be stated

- The table of descriptors says more: a connection that the run accepted has its number and how many bytes were left after the last `sendto`, and one to a name server has its query.
- The ledger gets the bytes from and for each name server, and one place for what a call for a client just gave.
- An event about a client has to be exactly what is in that place, and empties it. A message of a name server leaves the bytes in the same step in which the run gets it, so none can be dropped on the way.
- The story gets one step more: sending to a client what waits for it in the server.
- After 0, 1 or 2 was closed, no socket may be opened or accepted. Otherwise a client could get the number of standard output, and then the lines of the log. The program never does that, but the claim of the first stage would allow it.
- `serve` and its theorem stay as they are. That already follows each connection byte by byte.

### Choices

- **M7.** Points 12 to 16 and the new point 10 are the theorem of the second stage.
- **M8.** The program may hang up at any time, and the claim says so openly. To forbid it, the claim would have to say why each connection ends, and errors of Linux are among the reasons.
- **M9.** M2, M5 and M6 hold here too: what Rattle's model doesn't say is checked and not assumed, a point that fails goes back to the owner, and the list in the main README is brought up to date.

### Effort

A guess: 1,500 to 2,500 more lines of specifications and proofs, and 45 to 75 minutes with the reviews, going by the first stage.
