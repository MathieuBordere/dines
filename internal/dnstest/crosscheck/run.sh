#!/bin/sh
# Plays every scenario against a real Unbound in a container without a network.
# Usage: run.sh [-v] [scenario.rpl ...]
set -eu
here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../../.." && pwd)
build=$(mktemp -d)
trap 'rm -rf "$build"' EXIT

arch=$(docker info --format '{{.Architecture}}' | sed 's/aarch64/arm64/; s/x86_64/amd64/')
(cd "$repo" && GOOS=linux GOARCH=$arch CGO_ENABLED=0 go build -o "$build/crosscheck" ./internal/dnstest/crosscheck)
cp "$here/Dockerfile" "$build/"
docker build -q -t recurse-crosscheck "$build" >/dev/null

verbose=
if [ "${1:-}" = -v ]; then verbose=-v; shift; fi
if [ $# -eq 0 ]; then
	set -- "$repo"/testdata/scenarios/deckard/*.rpl
fi
for f in "$@"; do printf '%s\n' "/scenarios/$(basename "$f")"; done |
	xargs -n 6 -P 12 docker run --rm --network none --cap-add NET_ADMIN \
		--sysctl net.ipv6.conf.all.disable_ipv6=0 --sysctl net.ipv6.conf.lo.disable_ipv6=0 \
		-v "$repo/testdata/scenarios/deckard:/scenarios:ro" recurse-crosscheck $verbose
