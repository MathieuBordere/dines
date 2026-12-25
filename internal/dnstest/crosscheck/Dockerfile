FROM debian:trixie-slim
RUN apt-get update && apt-get install -y --no-install-recommends unbound iproute2 libfaketime \
	&& ln -s "$(find /usr/lib -name libfaketime.so.1)" /usr/lib/libfaketime.so.1
ENV FAKETIME_LIB=/usr/lib/libfaketime.so.1
COPY crosscheck /usr/local/bin/crosscheck
ENTRYPOINT ["/usr/local/bin/crosscheck"]
