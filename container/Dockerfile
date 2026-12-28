# Only the resolver and its configuration. The empty folders are for Proxmox:
# LXC mounts its own over /dev, /proc and /sys, and can't make them on a read-only
# disk. In /etc it looks for the user below, even though that is a number.
FROM scratch
COPY empty /dev/
COPY empty /etc/
COPY empty /proc/
COPY empty /sys/
COPY resolver dines.conf /
USER 1000:1000
STOPSIGNAL SIGTERM
ENTRYPOINT ["/resolver", "/dines.conf"]
