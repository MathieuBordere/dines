#!/bin/sh
# Fails if a frozen file changed, went missing or was added; see docs/TESTPLAN.md.
#
#   ./frozen.sh        compare the files with FROZEN.sha256
#   ./frozen.sh -list  print the checksums of the current files
set -eu
export LC_ALL=C
cd "$(dirname "$0")"

list() {
	git ls-files --cached --others --exclude-standard -- .github cmd/harness cmd/reference docker docs/CONTRACT.md \
		docs/TESTPLAN.md frozen.sh go.mod internal/dnstest internal/faults test.sh testdata | sort -u |
		while IFS= read -r file; do
			if [ -f "$file" ]; then
				echo "$(openssl dgst -sha256 -r "$file" | cut -d ' ' -f 1)  $file"
			fi
		done
}

if [ "${1-}" = -list ]; then
	list
	exit
fi
if list | diff FROZEN.sha256 -; then
	echo "The $(wc -l <FROZEN.sha256 | tr -d ' ') frozen files are unchanged."
else
	echo "frozen.sh: the frozen files changed" >&2
	exit 1
fi
