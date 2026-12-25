#!/bin/sh
# Plays the given scenarios, by default all of them, against Unbound and Knot Resolver in a container without a network.
# Usage: run.sh [-v] [-only=unbound|-only=knot] [file.rpl ...]
set -eu
here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../../.." && pwd)
build=$(mktemp -d)
trap 'rm -rf "$build"' EXIT

arch=$(docker info --format '{{.Architecture}}' | sed 's/aarch64/arm64/; s/x86_64/amd64/')
(cd "$repo" && GOOS=linux GOARCH=$arch CGO_ENABLED=0 go build -o "$build/crosscheck" ./internal/dnstest/crosscheck)
cp "$here/Dockerfile" "$here/clock.c" "$build/"
docker build -q -t recurse-crosscheck "$build" >/dev/null

flags=
while [ $# -gt 0 ]; do
	case $1 in
	-*) flags="$flags $1"; shift ;;
	*) break ;;
	esac
done
if [ $# -eq 0 ]; then
	set -- "$repo"/testdata/scenarios/*/*.rpl
fi
mkdir "$build/scenarios"
cp "$@" "$build/scenarios/"
(cd "$build/scenarios" && ls) | sed 's|^|/scenarios/|' |
	xargs -n 6 -P 12 docker run --rm --network none --cap-add NET_ADMIN \
		--sysctl net.ipv6.conf.all.disable_ipv6=0 --sysctl net.ipv6.conf.lo.disable_ipv6=0 \
		-v "$build/scenarios:/scenarios:ro" recurse-crosscheck $flags
