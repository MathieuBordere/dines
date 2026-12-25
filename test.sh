#!/bin/sh
# Tests a resolver in containers without a network. Needs Docker and Go.
#
#   ./test.sh [-run REGEXP] [-v] [-list]           check the tests on Unbound and Knot Resolver
#   ./test.sh -resolver PROGRAM [-run REGEXP] ...  test a Linux program that follows docs/CONTRACT.md
#
# The program must be built for the processor of the Docker host: the clock is
# simulated by tracing its system calls, which does not work under emulation.
set -eu
repo=$(cd "$(dirname "$0")" && pwd)
build=$(mktemp -d)
trap 'rm -rf "$build"' EXIT

mount=
if [ "${1-}" = -resolver ]; then
	file=$(cd "$(dirname "$2")" && pwd)/$(basename "$2")
	[ -x "$file" ] || { echo "test.sh: cannot run $file" >&2; exit 2; }
	mount=$file
	shift 2
	set -- -program /resolver "$@"
fi

arch=$(docker info --format '{{.Architecture}}' | sed 's/aarch64/arm64/; s/x86_64/amd64/')
(cd "$repo" && GOOS=linux GOARCH=$arch CGO_ENABLED=0 go build -o "$build/" ./cmd/harness ./cmd/reference)
cp -r "$repo/docker/Dockerfile" "$repo/docker/clock.c" "$repo/testdata/scenarios" "$build/"
docker build -q -t dines-test "$build" >/dev/null

# The tests mostly wait, so more parts than processors is fine.
parts=${PARTS:-$(docker info --format '{{.NCPU}}' | awk '{ n = 4 * $1; print (n > 16 ? 16 : n) }')}
status=0
pids=
i=0
while [ "$i" -lt "$parts" ]; do
	docker run --rm --network none --ipc none --read-only --tmpfs /tmp:mode=755 --cap-add NET_ADMIN --cap-add SYS_PTRACE \
		--sysctl net.ipv6.conf.all.disable_ipv6=0 --sysctl net.ipv6.conf.lo.disable_ipv6=0 \
		${mount:+-v "$mount:/resolver:ro"} dines-test -shard "$i/$parts" "$@" > "$build/out.$i" 2>&1 &
	pids="$pids $!"
	i=$((i + 1))
done
for pid in $pids; do wait "$pid" || status=1; done
cat "$build"/out.*
[ "$status" = 0 ] && echo "PASS" || echo "FAIL"
exit "$status"
