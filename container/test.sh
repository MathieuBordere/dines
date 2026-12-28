#!/bin/sh
# Builds the image, and checks it in Docker with the limits it gets on Proxmox.
# Needs what build.sh needs, and dig. No internet: the network has no way out.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
address=10.213.7.2 router=10.213.7.1 # The router is this computer, as Docker's gateway.
name=dines-container-test
build=$(mktemp -d)
clean() {
	docker rm -f $name >/dev/null 2>&1 || true
	docker network rm $name >/dev/null 2>&1 || true
	rm -rf "$build"
}
trap clean EXIT
fail() { echo "FAIL: $*" >&2; docker logs $name >&2 || true; exit 1; }
ask() { dig +tries=1 +time=2 "$@" -p 5300 "@$address" localhost A; }
run() { # ROUTER
	docker rm -f $name >/dev/null 2>&1 || true
	"$here/build.sh" $address "$1" "$build/dines.tar" >"$build/log" 2>&1 || { cat "$build/log" >&2; fail "build.sh"; }
	[ "$(stat -c %a "$build/dines.tar")" = 644 ] || fail "Proxmox can't read the image"
	docker load -q -i "$build/dines.tar" >/dev/null
	docker run -d --name $name --network $name --ip $address --read-only --cap-drop ALL \
		--security-opt no-new-privileges --cpus 1 --memory 128m --memory-swap 128m --ulimit nofile=4096:4096 dines >/dev/null
	for _ in $(seq 50); do
		if docker logs $name | grep -q event=start; then return; fi
		sleep 0.1
	done
	fail "it didn't start"
}
docker network create --internal --subnet 10.213.7.0/29 --gateway $router $name >/dev/null

run 10.213.7.3
ask +notcp >"$build/out" && fail "it answers a computer that isn't the router"

run $router
for how in +notcp +tcp; do
	ask $how >"$build/out" || fail "no answer with $how"
	grep -q '^localhost\..*127\.0\.0\.1$' "$build/out" || fail "a wrong answer with $how"
done
pid=$(docker inspect -f '{{.State.Pid}}' $name)
awk '$1 == "Uid:" || $1 == "Gid:" { if ($2 != 1000 || $3 != 1000) exit 1 }
	$1 == "CapEff:" || $1 == "CapPrm:" { if ($2 !~ /^0+$/) exit 1 }' "/proc/$pid/status" || fail "it has too many rights"
# Not from the running container, because Docker adds folders to that, such as /etc.
mkdir "$build/image"
tar -xf "$build/dines.tar" -C "$build/image"
files=$(for blob in "$build"/image/blobs/sha256/*; do tar -tf "$blob" 2>/dev/null || true; done | LC_ALL=C sort -u | xargs)
[ "$files" = "dev/ dines.conf etc/ proc/ resolver sys/" ] || fail "the image holds: $files"

docker stop -t 10 $name >/dev/null
[ "$(docker inspect -f '{{.State.ExitCode}}' $name)" = 0 ] || fail "it didn't stop by itself"
[ "$(docker logs $name | grep -c 'level=INFO')" = "$(docker logs $name | wc -l)" ] || fail "it logged a problem"
echo PASS
