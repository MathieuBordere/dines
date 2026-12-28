# Only the resolver and its configuration. The empty folders are where the
# container runtime mounts its own; it can't make them on a read-only disk.
FROM scratch
COPY empty /dev/
COPY empty /proc/
COPY empty /sys/
COPY resolver dines.conf /
USER 1000:1000
STOPSIGNAL SIGTERM
ENTRYPOINT ["/resolver", "/dines.conf"]
