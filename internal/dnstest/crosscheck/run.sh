#!/bin/sh
# Plays the given scenarios, or attacks by number, against Unbound
# and Knot Resolver in a container without a network. The default is everything.
# Usage: run.sh [-v] [-only=unbound|-only=knot] [file.rpl | attack:N ...]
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
	attacks=$(grep -c '^	{"' "$repo/internal/dnstest/attack.go")
	set -- "$repo"/testdata/scenarios/*/*.rpl $(seq -f attack:%g 0 $((attacks - 1)))
fi
mkdir "$build/scenarios"
for arg; do
	case $arg in
	attack:*) echo "$arg" ;;
	*) cp "$arg" "$build/scenarios/" && echo "/scenarios/$(basename "$arg")" ;;
	esac
done > "$build/list"
xargs -n 4 -P 10 docker run --rm --network none --cap-add NET_ADMIN \
	--sysctl net.ipv6.conf.all.disable_ipv6=0 --sysctl net.ipv6.conf.lo.disable_ipv6=0 \
	-v "$build/scenarios:/scenarios:ro" recurse-crosscheck $flags < "$build/list"
