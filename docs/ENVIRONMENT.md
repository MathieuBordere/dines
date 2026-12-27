# Target environment

The resolver parses packets from strangers, so assume it can be taken over and make that worth little.

## Design

An unprivileged container on Proxmox, built from an image that holds only the static binary: no shell, no package manager, no other programs.

| Measure | Effect |
|---|---|
| Unprivileged container, non-root user, no capabilities | Root inside the container is nobody on the host |
| Read-only root filesystem, no volumes | Nothing to change or leave behind |
| Memory, CPU and process limits | A flood cannot starve the host |
| Firewall, inbound: port 53 from the router only | Other devices cannot reach it |
| Firewall, outbound: port 53 to the internet only, LAN blocked | A break-in cannot spread to the home network |

The router asks this resolver first and falls back to its encrypted resolvers.

## What this requires of the program

- One static binary that writes no files and starts without a network.
- Listens on an unprivileged port.
- Logs to standard output and stops cleanly on SIGTERM.
- Respects its memory limit.

## To verify on the host before relying on it

- That Proxmox runs such an image with a read-only root and without capabilities.
- That its log ends up somewhere persistent and visible; the root key warning is useless otherwise.
- That the resolver's questions reach the name servers. The router catches all DNS and answers it as a recursive resolver, unless a machine is exempt. The resolver refuses such answers, so its lookups fail. `dig +norec @192.0.2.1 . NS` has to time out.
- That the router falls back when the resolver is down, and when it answers SERVFAIL.

If the first point fails, the alternative is a minimal Debian container with a hardened systemd service.
