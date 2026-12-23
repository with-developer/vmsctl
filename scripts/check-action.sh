#!/bin/bash
# Runs the script of the action's Scan step (action.yml) with a vmsctl that
# only writes what it is asked for, and checks what the summary input does:
# whether a job summary is written, and which warning is printed.
#
#   scripts/check-action.sh
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
fail() {
	echo "check-action: $*" >&2
	exit 1
}

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

# The Scan step is the last one of action.yml, and its script the last thing in it.
awk '/^    - name: / { scan = ($0 == "    - name: Scan"); run = 0 }
	run { sub(/^        /, ""); print }
	scan && /^      run: \|$/ { run = 1 }' "$root/action.yml" >"$tmp/scan.sh"
grep -q '^vmsctl scan .*--fail-on ' "$tmp/scan.sh" || fail "no script of the Scan step in action.yml"

mkdir "$tmp/bin"
cat >"$tmp/bin/vmsctl" <<'EOF'
#!/bin/sh
while [ $# -gt 0 ]; do
	if [ "$1" = --output ]; then echo "# the report" >"$2"; fi
	shift
done
EOF
chmod 0755 "$tmp/bin/vmsctl"

# check VALUE WRITTEN [WARNING]: with summary set to VALUE, the step succeeds, writes the job summary or not (yes or no),
# and prints WARNING and nothing else.
check() {
	: >"$tmp/summary.md"
	env PATH="$tmp/bin:$PATH" RUNNER_TEMP="$tmp" GITHUB_STEP_SUMMARY="$tmp/summary.md" \
		INPUT_IMAGE="" INPUT_IMAGE_TAR="" INPUT_ROOT=/ INPUT_PROFILE=kisa-2026 INPUT_PACK="" INPUT_FAIL_ON=high \
		INPUT_CONFIG="" INPUT_SARIF_FILE="" INPUT_LANG=en INPUT_SUMMARY="$1" \
		bash --noprofile --norc -eo pipefail "$tmp/scan.sh" >"$tmp/out" || fail "summary '$1' fails the step"
	written=no
	if [ -s "$tmp/summary.md" ]; then written=yes; fi
	[ "$written" = "$2" ] || fail "summary '$1': job summary written: $written, want $2"
	printf '%s' "${3:+$3$'\n'}" >"$tmp/want"
	cmp -s "$tmp/want" "$tmp/out" || fail "summary '$1' prints:
$(cat "$tmp/out")
want:
$(cat "$tmp/want")"
}

warning='::warning::no job summary: summary is true or false, not: '
check true yes
check false no
check "" no "$warning\"\""
check True no "$warning\"True\""
check yes no "$warning\"yes\""
check " true" no "$warning\" true\""
# Nothing in the value starts a workflow command of its own.
check $'yes\n::error::injected' no "$warning\"yes%0A::error::injected\""
check $'yes\r\n::add-mask::a' no "$warning\"yes%0D%0A::add-mask::a\""
check '100%0A::error::x' no "$warning\"100%250A::error::x\""
# shellcheck disable=SC2016 # the point: it is not expanded
check '$(id) `id` & \n' no "$warning"'"$(id) `id` & \n"'
# A long one is cut, before it is escaped: no escape is cut in half.
hundred=$(printf '%0100d' 0)
check "$hundred" no "$warning\"$hundred\""
check "${hundred}1" no "$warning\"$hundred...\""
check "${hundred%0}%tail" no "$warning\"${hundred%0}%25...\""

echo "check-action: ok"
