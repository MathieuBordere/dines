#!/bin/sh
# Has Antigravity's agy review commits, and prints its findings.
#
#   review/review.sh [-new] [-note FILE] [BASE]
#
# It reviews the commits after BASE, by default those since the last review. All
# reviews of a repository share one conversation, so that agy remembers the earlier
# ones; -new starts another. FILE holds answers to findings, or what to look at.
# Needs git, jq and agy, signed in.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
model=${REVIEW_MODEL:-gemini-4-neon-high}

new= note=
while [ $# -gt 0 ]; do
	case $1 in
	-new) new=1 ;;
	-note) [ $# -gt 1 ] || { echo "review.sh: -note needs a file" >&2; exit 2; }; note=$(cat "$2"); shift ;;
	-*) sed -n '2,9s/^# \{0,1\}//p' "$0" >&2; exit 2 ;;
	*) break ;;
	esac
	shift
done

repo=$(git rev-parse --show-toplevel)
state=${XDG_STATE_HOME:-$HOME/.local/state}/review/$(basename "$repo")-$(printf %s "$repo" | git hash-object --stdin | cut -c1-8)
mkdir -p "$state"
if [ -n "$new" ]; then rm -f "$state/conversation"; fi

head=$(git rev-parse HEAD)
base=${1:-$(cat "$state/reviewed" 2>/dev/null || true)}
[ -n "$base" ] || { echo "review.sh: the first review needs a BASE" >&2; exit 2; }
base=$(git rev-parse --verify "$base^{commit}")
if [ "$base" = "$head" ] && [ -z "$note" ]; then
	echo "review.sh: nothing new since $(git rev-parse --short "$base")" >&2
	exit 2
fi
if ! git diff --quiet HEAD; then echo "review.sh: uncommitted changes are not reviewed" >&2; fi

# agy works in a clone of its own, always at the same place, so that it can't touch
# the real files and its conversation keeps its folder.
clone=$state/clone
[ -d "$clone" ] || git clone -q --no-hardlinks "$repo" "$clone"
git -C "$clone" fetch -q "$repo" HEAD
git -C "$clone" checkout -q --detach --force "$head"
git -C "$clone" clean -qffdx

rm -f "$state/allow"
if ! "$here/prepare.sh" "$state" >"$state/checks" 2>&1; then
	cat "$state/checks" >&2
	echo "review.sh: the checks failed, so there is nothing to review yet" >&2
	exit 1
fi

{
	if [ -s "$state/conversation" ]; then
		echo "This continues your earlier reviews. The same instructions and output format apply."
	else
		cat "$here/INSTRUCTIONS.md"
	fi
	echo
	if [ "$base" = "$head" ]; then
		echo "There are no new commits."
	else
		echo "Review the commits $base..$head. The folder is at the last one."
	fi
	printf '\nThe review script, not the author, just ran these checks on that commit:\n\n%s\n' "$(cat "$state/checks")"
	if [ -n "$note" ]; then printf '\nNote from the author:\n\n%s\n' "$note"; fi
} >"$state/prompt"

# Commands run without asking, but only in the sandbox. That can reach the internet, but
# no files except the clone and what prepare.sh lists. Anything that would need approval ends the run,
# since nobody can give it.
settings=$(jq -n --arg files "$(cat "$state/allow" 2>/dev/null || true)" '{
	enableTerminalSandbox: true,
	toolPermission: "proceed-in-sandbox",
	permissions: {allow: (["read_url(*)"] + ($files | split("\n") | map(select(. != ""))))}
}')
set -- --model "$model" --mode accept-edits --sandbox --settings "$settings" --disable-slash-commands \
	--print-timeout 45m --output-format json --json-schema "$here/schema.json"
if [ -s "$state/conversation" ]; then set -- "$@" --conversation "$(cat "$state/conversation")"; fi
result=$state/$(date +%Y%m%d-%H%M%S).json
(cd "$clone" && agy "$@" --print "$(cat "$state/prompt")" </dev/null) >"$result" || true

# Also after a failure, so that another try goes on from there.
id=$(jq -r '.conversation_id // empty' "$result" 2>/dev/null || true)
if [ -n "$id" ]; then echo "$id" >"$state/conversation"; fi

if ! jq -e '.status == "SUCCESS" and (.structured_output | type == "object")' "$result" >/dev/null 2>&1; then
	echo "review.sh: agy gave no review; see $result" >&2
	jq -r '.error // empty' "$result" >&2 2>/dev/null || true
	exit 1
fi
if ! git -C "$clone" diff --quiet HEAD || [ "$(git -C "$clone" rev-parse HEAD)" != "$head" ]; then
	echo "review.sh: agy changed committed files in its clone, so it may not have reviewed what you wrote" >&2
fi
echo "$head" >"$state/reviewed"

jq -r '
	.structured_output
	| (.replies[] | "Reply to \(.id): \(.verdict). \(.reason)\n"),
	  (.findings[] | "\(.id) [\(.severity)] \(.file):\(.line)\n  \(.claim)\n  Evidence: \(.evidence)\n  Suggestion: \(.suggestion)\n"),
	  "\(.findings | length) findings. \(.summary)"' "$result"
echo "Result: $result"
echo "Open the conversation: cd $clone && agy --conversation $id"
