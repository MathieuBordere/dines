# The checks were made with this version of Unbound.
FROM debian:trixie-slim AS unbound
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl gcc make libc6-dev libssl-dev libexpat1-dev
WORKDIR /src
RUN curl -sfLO https://nlnetlabs.nl/downloads/unbound/unbound-1.26.3.tar.gz \
	&& echo "9a5d920d9bfbfda561a9e14fad286f3d76906d037c5a152c75c895539da5df04  unbound-1.26.3.tar.gz" | sha256sum -c \
	&& tar xzf unbound-1.26.3.tar.gz --strip-components 1 \
	&& ./configure --prefix=/usr --disable-dsa --disable-shared && make -j4 && make install DESTDIR=/out \
	&& make clean && ./configure --prefix=/usr --disable-dsa --disable-shared --disable-sha1 && make -j4 && cp unbound /out/usr/sbin/unbound-no-sha1
COPY clock.c .
RUN gcc -static -O2 -Wall -Werror -o /out/clock clock.c

FROM debian:trixie-slim
RUN apt-get update && apt-get install -y --no-install-recommends knot-resolver iproute2 libssl3t64 libexpat1
COPY --from=unbound /out/usr/sbin/unbound /out/usr/sbin/unbound-no-sha1 /usr/sbin/
COPY --from=unbound /out/clock /usr/local/bin/clock
COPY reference /usr/local/bin/
COPY harness /usr/local/bin/
COPY scenarios /scenarios
# The resolver runs as another user, which must not see the answers. Some versions
# of Docker ignore COPY --chmod for the folder itself.
RUN chmod -R go= /usr/local/bin/harness /scenarios
ENTRYPOINT ["harness", "-scenarios", "/scenarios"]
