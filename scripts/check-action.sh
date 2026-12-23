#!/bin/bash
# Runs the scripts of the action's steps (action.yml) with a vmsctl that only
# writes what it is asked for, and checks what they print: the warning and the
# job summary of the summary input, and that no value of an input, and nothing
# install.sh or vmsctl says about one, is a workflow command of its own.
#
#   scripts/check-action.sh
#
# The functions the steps print with are in scripts/action-log.sh.
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
fail() {
	echo "check-action: $*" >&2
	exit 1
}

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

# script STEP: the script of a step of action.yml, which is the last thing in the step.
script() {
	awk -v step="    - name: $1" '/^    - name: / { found = ($0 == step); run = 0 }
		run { sub(/^        /, ""); print }
		found && /^      run: \|$/ { run = 1 }' "$root/action.yml"
}
script "Install vmsctl" >"$tmp/install.sh"
grep -q '^sh .*/install.sh" ' "$tmp/install.sh" || fail "no script of the Install step in action.yml"
script Scan >"$tmp/scan.sh"
grep -q '^vmsctl scan .*--fail-on ' "$tmp/scan.sh" || fail "no script of the Scan step in action.yml"

mkdir "$tmp/bin"
# Like vmsctl, it says which --config it cannot read, as it was given.
cat >"$tmp/bin/vmsctl" <<'EOF'
#!/bin/sh
if [ "$2" = --help ]; then echo "table, markdown"; exit; fi
while [ $# -gt 0 ]; do
	if [ "$1" = --config ]; then
		printf 'vmsctl: --config: stat %s: no such file or directory\n' "$2" >&2
		exit 2
	fi
	if [ "$1" = --output ]; then echo "# the report" >"$2"; fi
	shift
done
EOF
# An image that is not here, and a registry that refuses it with a message of its own.
cat >"$tmp/bin/docker" <<'EOF'
#!/bin/sh
if [ "$1" = pull ]; then printf 'denied: %s\n::error::x\n' "$3" >&2; fi
exit 1
EOF
# For install.sh, which is the real one: a Linux machine without a network.
cat >"$tmp/bin/uname" <<'EOF'
#!/bin/sh
if [ "$1" = -m ]; then echo x86_64; else echo Linux; fi
EOF
printf '#!/bin/sh\nexit 6\n' >"$tmp/bin/curl"
chmod 0755 "$tmp/bin/"*

# run STEP [NAME=VALUE...]: runs the script of a step with these variables, and leaves what it prints in $tmp/out and its
# exit code in $code.
run() {
	local step=$1
	shift
	: >"$tmp/summary.md"
	code=0
	env PATH="$tmp/bin:$PATH" RUNNER_TEMP="$tmp" RUNNER_OS=Linux \
		GITHUB_STEP_SUMMARY="$tmp/summary.md" GITHUB_PATH="$tmp/path" \
		ACTION_PATH="$root" ACTION_REF="" INPUT_VERSION="" \
		INPUT_IMAGE="" INPUT_IMAGE_TAR="" INPUT_ROOT=/ INPUT_PROFILE=kisa-2026 INPUT_PACK="" INPUT_FAIL_ON=high \
		INPUT_CONFIG="" INPUT_SARIF_FILE="" INPUT_LANG=en INPUT_SUMMARY=true "$@" \
		bash --noprofile --norc -eo pipefail "$tmp/$step.sh" >"$tmp/out" 2>&1 || code=$?
}

# prints WHAT TEXT: the last run printed TEXT and nothing else.
prints() {
	printf '%s' "${2:+$2$'\n'}" >"$tmp/want"
	cmp -s "$tmp/want" "$tmp/out" || fail "$1 prints:
$(cat "$tmp/out")
want:
$(cat "$tmp/want")"
}

# check VALUE WRITTEN [WARNING]: with summary set to VALUE, the step succeeds, writes the job summary or not (yes or no),
# and prints WARNING and nothing else.
check() {
	run scan INPUT_SUMMARY="$1"
	[ "$code" = 0 ] || fail "summary '$1' fails the step"
	written=no
	if [ -s "$tmp/summary.md" ]; then written=yes; fi
	[ "$written" = "$2" ] || fail "summary '$1': job summary written: $written, want $2"
	prints "summary '$1'" "${3:-}"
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

# refuses STEP CODE NAME=VALUE TEXT: with this variable (and no job summary) the step ends with exit code CODE, and prints
# TEXT and nothing else.
refuses() {
	local root_input=/
	if [[ "$3" = INPUT_IMAGE=* ]]; then root_input=""; fi # one of the two
	run "$1" INPUT_ROOT="$root_input" INPUT_SUMMARY=false "$3"
	[ "$code" = "$2" ] || fail "$3: exit code $code, want $2"
	prints "$3" "$4"
}

# A refused value of the other inputs: as it is, and escaped and cut like the one of summary.
refused_value() {
	refuses scan 2 "$1=no 1" "::error::$2: no 1"
	refuses scan 2 "$1="$'no\r\n::error::x' "::error::$2: no%0D%0A::error::x"
	refuses scan 2 "$1=no%0A" "::error::$2: no%250A"
	refuses scan 2 "$1=-$hundred" "::error::$2: -${hundred%0}..."
}
refused_value INPUT_FAIL_ON "fail-on is low, medium, high or none, not"
refused_value INPUT_LANG "lang is en or ko, not"
refused_value INPUT_IMAGE "image is not an image reference"
# A line break separates two profiles, as a space does.
profile='::error::profile is a profile ID, or several separated by spaces, not: '
refuses scan 2 INPUT_PROFILE='kisa-2026 X' "${profile}X"
refuses scan 2 INPUT_PROFILE=$'kisa-2026\n::error::x' "${profile}::error::x"
refuses scan 2 INPUT_PROFILE=$'a\r::error::x%0A' "${profile}a%0D::error::x%250A"

# What vmsctl says about a value: what would be a command is none any more, and other text stays. The runner also ends a
# line at a carriage return, takes any white space before the command, and reads ##[error] anywhere in a line.
refuses scan 2 INPUT_CONFIG='a::b [c] # d.yml' 'vmsctl: --config: stat a::b [c] # d.yml: no such file or directory'
refuses scan 2 INPUT_CONFIG=$'a\n::error::x' $'vmsctl: --config: stat a\n: :error::x: no such file or directory'
refuses scan 2 INPUT_CONFIG=$'a\r \t\xc2\xa0::error::x' $'vmsctl: --config: stat a  \t\xc2\xa0::error::x: no such file or directory'
refuses scan 2 INPUT_CONFIG='a##[error]x' 'vmsctl: --config: stat a## [error]x: no such file or directory'
refuses scan 2 INPUT_CONFIG=$'a\n\r \t\xc2\xa0::error::x' $'vmsctl: --config: stat a\n  \t\xc2\xa0: :error::x: no such file or directory'
refuses scan 2 INPUT_CONFIG=$'a\n  \xed\x97\x88\xec\x9a\xa9 ::/0' $'vmsctl: --config: stat a\n  \xed\x97\x88\xec\x9a\xa9 ::/0: no such file or directory'
# Also in the scans before the gate: the one for the SARIF file ends the step, the one for the summary does not.
run scan INPUT_CONFIG=$'a\n::error::x' INPUT_SARIF_FILE="$tmp/a.sarif"
[ "$code" = 2 ] || fail "the SARIF scan: exit code $code, want 2"
prints "the SARIF scan" $'vmsctl: --config: stat a\n: :error::x: no such file or directory'
said=$'vmsctl: --config: stat a\n: :error::x: no such file or directory'
run scan INPUT_CONFIG=$'a\n::error::x'
[ "$code" = 2 ] || fail "the summary scan: exit code $code, want 2"
prints "the summary scan" "$said"$'\n'"$said"

# What docker says about an image.
refuses scan 1 INPUT_IMAGE=example.org/a:1 $'denied: example.org/a:1\n: :error::x'

# And install.sh, about the version input.
version='install.sh: not a release version: '
refuses install 1 INPUT_VERSION=latest "${version}latest"
refuses install 1 INPUT_VERSION=$'v1.0.0\n::error::x' "${version}v1.0.0"$'\n: :error::x'
refuses install 1 INPUT_VERSION='##[error]x' "${version}## [error]x"

# The ref that is no release tag.
ref() {
	refuses install 1 "ACTION_REF=$1" "::warning::the action is pinned to $2, which is not a release tag: installing the latest vmsctl release. Pin the action to a release tag, or set the version input.
install.sh: could not find the latest release"
}
ref main main
ref 'a%0Ab' 'a%250Ab'
ref "${hundred}1" "$hundred..."

# A line is in the log when it is printed, not when the program ends: a download that hangs has said what it downloads.
# shellcheck source=scripts/action-log.sh
. "$root/scripts/action-log.sh"
# shellcheck disable=SC2094 # the point: what is written is read before the end
{
	echo downloading
	for _ in 1 2 3 4 5 6 7 8 9 10; do
		if [ -s "$tmp/live" ]; then break; fi
		sleep 0.5
	done
	cp "$tmp/live" "$tmp/seen"
} | no_commands >"$tmp/live"
[ "$(cat "$tmp/seen")" = downloading ] || fail "a line is held back until the program ends"

echo "check-action: ok"
