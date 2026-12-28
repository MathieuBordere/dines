# Target environment

The resolver parses packets from strangers, so assume it can be taken over and make that worth little.

## Design

An unprivileged container on Proxmox, built from an image that holds only the static binary and its configuration: no shell, no package manager, no other programs. [The steps](../container/README.md) say how to build it, set it up and undo it.

| Measure | Effect |
|---|---|
| Unprivileged container, non-root user, no capabilities | Root inside the container is nobody on the host |
| Read-only root filesystem, no volumes | Nothing to change or leave behind |
| A timer on the host | Starts the container again within about 15 seconds after it stopped |
| Memory, CPU and process limits | A flood cannot starve the host |
| Firewall, inbound: port 5300 from the router only | Other devices cannot reach it |
| Firewall, outbound: port 53 to the internet only, over IPv4, LAN blocked | A break-in cannot spread to the home network |

The port is 5300, because Proxmox has no setting that gives an ordinary user port 53. The container only has IPv4, because Proxmox can't let such a container choose its own IPv6 address, as devices at home do.

The router asks this resolver first and falls back to its encrypted resolvers.

**Privacy:** the resolver asks name servers without encryption, because nearly all of them offer none. The internet provider can read which names the home looks up. With the encrypted resolvers alone it can't, but then their operators can.

**Safety of the fallback:** the router also asks the encrypted resolvers what this one refuses, so they must check DNSSEC as well.

## What this requires of the program

- One static binary that writes no files and starts without a network.
- Listens on an unprivileged port.
- Logs to standard output and stops cleanly on SIGTERM.
- Respects its memory limit.

## To verify on the host before relying on it

[The steps](../container/README.md) check each of these:

- That Proxmox runs such an image with a read-only root and without capabilities. Running application containers from such images is a technology preview.
- That its log ends up somewhere persistent and visible; the root key warning is useless otherwise.
- That the resolver's questions reach the name servers. If the router catches all DNS and answers it as a recursive resolver, the resolver refuses such answers, and every lookup fails. Then its address needs an exemption. `dig +norec @192.0.2.1 . NS` has to time out.
- That the router falls back when the resolver is down, and when it answers SERVFAIL.

If the first point fails, the alternative is a minimal Debian container with a hardened systemd service.
