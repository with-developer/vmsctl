# shellcheck shell=bash
# What the steps of the action (action.yml) print in the log: a value of an input is not ours, and the runner takes a
# line of the log that looks like a workflow command for one.

# escaped VALUE prints a value for the text of a workflow command: at most 100 characters of it, and escaped as such a
# command wants it, so that a line break in the value cannot start another command.
escaped() {
	local value="${1:0:100}"
	if [ "$value" != "$1" ]; then value="$value..."; fi
	value="${value//'%'/%25}"
	value="${value//$'\r'/%0D}"
	value="${value//$'\n'/%0A}"
	printf '%s' "$value"
}

# no_commands copies what another program says, line by line as it comes, with no workflow command in it: "::error" at the
# start of a line becomes ": :error", and "##[" anywhere "## [". The runner also ends a line at a carriage return (here a
# space), and skips white space before the "::", that outside ASCII too (here any byte that is not a visible ASCII
# character).
no_commands() {
	local line LC_ALL=C command='^([^!-~]*)::([A-Za-z].*)$'
	while IFS= read -r line || [ -n "$line" ]; do
		line="${line//$'\r'/ }"
		if [[ "$line" =~ $command ]]; then line="${BASH_REMATCH[1]}: :${BASH_REMATCH[2]}"; fi
		printf '%s\n' "${line//'##['/## [}"
	done
}
