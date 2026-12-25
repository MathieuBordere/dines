#!/bin/sh
# review.sh runs this before each review, outside agy's sandbox: prepare.sh STATE
#
# It proves the commit in agy's clone, in STATE/clone, and prints the result for agy. It
# keeps Bazel's files in STATE/bazel, so that agy can build again quickly,
# and lists in STATE/allow which files the sandbox needs for that.
set -eu
state=$1
here=$(cd "$(dirname "$0")" && pwd)

cd "$state/clone"
echo '$ ./frozen.sh'
./frozen.sh

rattle=$(cd "$here/../../rattle" 2>/dev/null && pwd -P) || rattle=
if [ ! -x "$rattle/rattle/build/rattle" ]; then
	echo "Rattle isn't on this machine, so no proof was checked."
	exit
fi
# The clone looks for Rattle beside itself, like the real repository.
ln -sfn "$rattle" "$state/rattle"
mkdir -p "$state/bazel"
cat >"$state/allow" <<END
read_file($rattle)
read_file($state/rattle)
read_file(${XDG_CACHE_HOME:-$HOME/.cache}/bazelisk)
write_file($state/bazel)
END

# Without --batch, Bazel would leave a server that the sandbox can't reach.
bazel="bazel --batch --output_user_root=$state/bazel build --color=no --curses=no --noshow_progress"
for module in trial resolver; do
	echo "\$ cd $module && $bazel //..."
	status=0
	(cd $module && $bazel //...) >"$state/build" 2>&1 || status=$?
	grep -v '^  bazel-bin/' "$state/build" | tail -n 40
	echo "Exit status $status."
	[ "$status" = 0 ] || exit 1
done
echo "You can run the same commands, also after changing code to see whether its proof fails. .git is read-only in the sandbox, so undo such changes with: git show HEAD:./PATH >PATH"
