# Refuted findings

Each with the reason, so that nobody has to look into it twice.

- **"A CNAME bit is fine in a proof that a DS record is missing."** RFC 5155 requires that bit to be unset for DS too (sections 7.2.4 and 8.6), and RFC 6840 (section 4.3) makes no exception.
- **"An alias of a name server's name must be followed."** Such a name may not be an alias, nor lie below a DNAME record (RFC 2181, section 10.3; RFC 6672, section 5.1).
- **"The timer `dines-watch@` makes an ordering cycle at boot."** Only in the user instance of systemd, which starts `basic.target` after `timers.target`. The system instance doesn't (`systemctl show basic.target -p After`), and a real boot had no cycle.
