# Design: the theorem about `main`

The second theorem of [THEOREM.md](../../docs/THEOREM.md), first stage (T6): the loop around the sockets, about 1,000 lines that are only tested. **Not approved, and not started.** Only a trial is proven.

The first theorem says what a run of `Server` does, whatever happens. This one ties that run to the outside: **after each system call of the program, there is a run of `Server` whose events and actions are the calls so far.** So the seven points hold for what really came in and went out.

## What it says

After each system call that returned, either the program is still starting and sent nothing, or there is a run for which all of this holds:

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
- That Linux delivers what is sent, writes all of a line, or tells of all that came in.
- That each query is tried. A program that reports all of them as failed would pass.
- That the socket of each finished query is closed, or that sockets have the right options.
- At which moment a signature was valid: only that it was at some moment. Only the first theorem says which. The settings of the proof are fixed before the clocks are read.
- What the other lines in the log say, or that somebody reads them.
- That the program starts, or ends after SIGTERM.
- Rattle's own calls for memory. They aren't in its list of calls.

## The trial

A program of 140 lines around the real `Server`: it reads the configuration, gets packets and sends replies, over IPv4 and IPv6. It leaves out queries, connections and clocks, and gets its socket and the configuration from outside.

- **Proven**, without open goals or axioms: points 2, 3 and 11, and that it never panics. The strict build takes half a minute.
- It ran, and answered a question for `localhost`.
- Three planted mistakes were refused: a reply sent twice, a shortened one, and one to another port.
- It took 500 lines of specifications and proofs.
- The first theorem reaches `main` through a function that does nothing, and whose contract is that theorem.

## What has to change in the code

| Change | Why |
|---|---|
| `resolver` makes the system calls for sockets, files and clocks itself, through the wrappers in `std::os::linux` | The library's own types promise nothing about their calls |
| Queries over UDP name their address in `sendto`. The socket stays connected to the same one. | Then the call itself shows where the query goes. Tried: Linux still keeps strangers out, and still reports a closed port. |
| Epoll gets the socket before the query is sent | Now a query can go out and then count as failed, if epoll refuses |
| `perform` handles the events that follow from failed queries in their order | Now it takes the last one first, so replies and warnings can go out in another order than in the run |
| The program compares the sender of a server's packet, address and port, with what it asked | Linux does that already, but Rattle's model doesn't say so |
| A new socket with the number of one that is still open is refused, and not closed, because that would close the other one | Linux never does that, but Rattle's model doesn't say so. Checking it saves an assumption. |
| The time never goes back: the later of the last two readings counts | The same, for the monotonic clock |
| Before it waits, the program asks `next` once more | The 13 seconds are proven for the moment when `next` finds nothing. Now the loop still sweeps and writes after that. |
| Each line of the log is built first, and then written | So the claim can speak of whole lines |

Nothing of this should be visible from outside. All frozen tests run again.

## How it is stated

- For each sort of event and action, a function takes the list of calls and gives what they did, such as all packets that came in. The claim compares that with the same list for the run.
- A socket is known by its number, from the call that opened it until `close`. A call that gives a number which is still open doesn't count.
- Statement in `resolver/specs`, proofs in `resolver/proofs`. `serve` only gets the one new contract.

## Choices

- **M1.** The eleven points are the theorem.
- **M2.** What Linux surely does, but Rattle's model doesn't say, is checked by the program and not assumed.
- **M3.** Point 8 is about each wait, not about each reply, because a claim about system calls can't say that something will happen.
- **M4.** TCP comes after this stage, and the owner decides about it then. The trial suggests that it is easier than I thought: the first theorem already deals with bytes that arrive in pieces, and the numbers of sockets have to be followed for UDP anyway. I haven't tried it.
- **M5.** If a point turns out to be false or unprovable, work on it stops and the owner decides.
- **M6.** Afterwards, the list in the main README is brought up to date.

## Effort

A guess: 3,500 to 6,000 lines of specifications and proofs, and 2 to 3 hours with the reviews. That is more than the 2,000 to 3,500 lines in THEOREM.md, because the first theorem took almost twice its guess.
