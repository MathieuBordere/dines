#!/bin/sh
# Proves and builds the resolver, and makes a container image of it for Proxmox.
#
#   container/build.sh ADDRESS ROUTER FILE
#
# It will listen on port 5300 of ADDRESS and only answer ROUTER, both IPv4
# addresses. FILE becomes an OCI archive; Proxmox wants a name that ends in .tar.
# Needs Docker 25 or later, Bazel, and Rattle's compiler.
set -eu
[ $# = 3 ] || { sed -n '2,8s/^# \{0,1\}//p' "$0" >&2; exit 2; }
address=$1 router=$2 file=$3
case $file in *.tar) ;; *) echo "build.sh: the name $file has to end in .tar" >&2; exit 2 ;; esac
for ip in "$address" "$router"; do
	echo "$ip" | awk -F. '{ for (i = 1; i <= 4; i++) if ($i !~ /^(0|[1-9][0-9]?[0-9]?)$/ || $i > 255) exit 1; exit NF != 4 }' ||
		{ echo "build.sh: $ip is not an IPv4 address" >&2; exit 2; }
done
repo=$(cd "$(dirname "$0")/.." && pwd)
umask 022
build=$(mktemp -d)
trap 'rm -rf "$build"' EXIT

(cd "$repo/resolver" && bazel build //resolver)

mkdir "$build/empty"
cp "$repo/container/Dockerfile" "$repo/resolver/bazel-bin/resolver/resolver" "$build/"
{
	echo "listen $address:5300"
	echo "allow $router/32"
	echo "# The container only has the fixed IPv4 address that Proxmox gives it."
	echo "ipv6 no"
	echo "# Leaves most of the container's 128 MB for open questions and connections."
	echo "cache-bytes 16777216"
	cat "$repo/resolver/compare/root.conf"
} >"$build/dines.conf"

docker build -q --platform linux/amd64 -t dines "$build" >/dev/null
docker save -o "$build/dines.tar" dines
# Proxmox only takes it for an OCI image with these; older versions of Docker leave them out.
for name in oci-layout index.json; do
	tar -tf "$build/dines.tar" "$name" >/dev/null || { echo "build.sh: this Docker doesn't write OCI archives" >&2; exit 1; }
done
# Docker makes it private, but Proxmox unpacks it as a user without rights on the host.
install -m 644 "$build/dines.tar" "$file"
sha256sum "$file"
