# Refuted findings

Each with the reason, so that nobody has to look into it twice.

- **"A CNAME bit is fine in a proof that a DS record is missing."** RFC 5155 requires that bit to be unset for DS too (sections 7.2.4 and 8.6), and RFC 6840 (section 4.3) makes no exception.
