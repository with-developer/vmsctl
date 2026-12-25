# Contributing to vmsctl

Thanks for helping. This page explains how the project is put together and what a change needs
before it is merged. Design decisions live in [docs/adr](docs/adr/); please read the
[vision](docs/VISION.md) first — its principles are not up for negotiation in a pull request.

## Ground rules

- **No false PASS.** If a check cannot decide, it reports `ERROR` or `MANUAL`. Every check has a
  test case where its input is absent, unavailable or incomplete, and that case must not pass.
- **Observation only.** Code never changes the scanned host. Only collectors touch the host, and
  only through `internal/hostfs`; commands come from a fixed list with fixed arguments. Lint rules
  enforce this (`make lint`).
- **Secrets never become facts.** Collectors expose derived values (the hash algorithm, not the
  hash).
- **Clean-room content.** Write titles, descriptions and guidance in your own words. Never copy
  text from CIS Benchmarks or the KISA guide; reference control IDs only.

## Getting started

```sh
git clone https://github.com/with-developer/vmsctl
cd vmsctl
make test   # unit tests with the race detector
make lint   # golangci-lint, the ADR 0004 lint guards and go.mod tidiness
make build  # ./vmsctl
```

Linux-only code (`*_linux.go`) is tested in CI, or locally in Docker:

```sh
docker run --rm -v "$PWD":/src:ro -w /src -e GOCACHE=/tmp/gc golang:1.27 go test ./...
```

## How a check is built

1. A **collector** (`internal/collect`) reads the host and returns typed **facts** ([docs/facts.md](docs/facts.md) lists them all), for example
   `pam.lockout.login.enforced` or `services.started`. Collectors decide what files mean the way
   the program that reads them does, and say when what they saw is incomplete.
2. A **check** (`rules/<area>/<name>.yaml`) compares facts with what is expected, in one of five
   kinds: `setting`, `file`, `violations`, `expect` (a CEL expression) or `manual`.
3. A **profile** (`profiles/<id>.yaml`) maps a standard's controls to checks.

Checks and profiles of your own do not need a change to vmsctl: put them in a
[policy pack](docs/packs.md) (`vmsctl pack test` runs their tests). Built-in checks are the ones that
belong to everyone; a pack's checks have an area that starts with `x-`.

### Writing a check

```yaml
id: services.no-telnet
version: 1
title: Telnet is not started
severity: medium
description: Lists the ways the telnet service is started.
rationale: Telnet sends passwords and sessions in clear text.
remediation: Disable telnet and use SSH.
violations:
  over: services.started
  as: s
  where: s.service in ["telnet", "telnetd"] || s.program.matches("/(in\\.)?telnetd$")
  key: s.kind + ":" + s.name
  text: s.name + " (" + s.kind + ") at " + s.source
  allow_empty: true
tests:
  - name: not started
    facts:
      services: {started: []}
    want: PASS
  - name: started
    facts:
      services: {started: [{service: telnet, name: telnet.socket, kind: unit, source: "/etc/systemd/system/sockets.target.wants/telnet.socket"}]}
    want: FAIL
  - name: running units unknown
    input: incomplete
    incomplete: [services]
    facts:
      services: {started: []}
    want: ERROR
```

`go test ./rules` loads every rule, type-checks its expressions against the facts and runs its
tests. Each automated check needs a `PASS` case, a `FAIL` case and an absent, unavailable or
incomplete case that does not pass. The fact documents in tests are validated against the fact
types, so a misspelled field is an error.

- An `expect` check shows the values of the fact paths it reads. When that does not say what is
  wrong (a long alternative), add `failure:`, one sentence shown first when the check fails.
- A check that needs a person is `manual`; give it `show:` so the reviewer starts from facts, and `show_partial: true` when it
  only lists what there is, so that the reviewer gets the rest of the list when a part of it could not be read.
  Keep the automated checks and the review check apart: a control with a MANUAL check never
  becomes PASS, so a review check that only applies where the automated ones cannot (another
  mail server, a missing configuration file) uses `applies`.
- A profile's `revision` goes up with every change to which checks a control maps to. Control
  waivers written for an older revision stop applying, which is intended.
- Every control of a built-in profile has an `area` (`accounts`, `files`, `services`, `patches` or `logs`; for `kisa-2026`, the
  guide's own sections), which groups it on the dashboard's host page. It is for reading only: it is not in the profile digest and
  needs no new revision. A pack's profile cannot set it, since the server knows only the built-in profiles.
- A `file` check can say which groups alone may have any access with `group_read`: when the file has a group permission, its group
  must be one of them (`files.ssh-host-keys-perms`: 0600 whatever the group, 0640 only for `ssh_keys`). It is not in the ADR 0006
  table, which predates it.
- In a `file` check, `root_group_write: true` lets the group root write although `mode` does not, while nobody besides root is in it and
  no ACL lets others write (`files.startup-scripts`: a package ships a unit as root:root 0664). When who is in the group is
  not known, the check is an `ERROR`. Leave it out where the standard asks for the mode itself.
- A built-in `file` check can take what it says from string parameters: `params.<name>` as an element of `paths`, `owner`, `group` or `group_read` (one or
  more values, separated by commas) and as `mode` or `missing` (`files.path-perms`). The paths are then at most 10, without wildcards
  and not under /proc, /sys or /dev, and a profile with values that such a check cannot have does not load. A pack's check says itself what it lists.
- In a `file` check about files that often have a file system of their own (/boot, /var/log), `empty_is_unmounted: true` makes an empty
  directory, and a file that is missing from one, an `ERROR` in a mounted root (`--root`): what is there on the host was not seen.
- A string parameter that a built-in check cannot do without (`params.name` of `sysctl.parameter`) has the default `""`, `applies` false without it,
  and says so with `from_profile`: `required`, `optional`, `unless <parameter>` (required without that one) or `with <parameter>` (required
  beside it). A profile that leaves out a required one does not load. The profile of a policy pack may set such a parameter too, so mark
  one only when no value of it can pick a file to read or make the check show a secret, and limit it: `one_of` (the names that the
  facts have), `matches` (a regular expression for the whole value) or `pattern: true` (the value is a regular expression itself, with a
  limit on its size). Leave it unmarked and only built-in profiles can set it.
  The checks of a pack cannot use these keys.
- In a `file` check, the wildcards of a glob also match names that start with a dot. When the program that reads the
  directory skips some names, the check says which with `skip_names`, file name patterns that leave out a glob's matches
  (never a literal path): `[".*"]` for sshd's `Include` and other glob(3) users, `["*.*", "*~"]` for sudo's
  `@includedir`. Leave it out when the program reads hidden files or you are not sure it skips them: a file it reads
  must never be skipped.
- In a `file` check, a symbolic link to a missing target is an `ERROR`, not a missing file: whoever creates the target decides what
  the file is. Where such links are ordinary leftovers, as those of systemd to the units of a removed package,
  `dead_links_to` names the directories in which a missing target counts as a missing file. It does so only while root alone can
  write the directory and those on the way to it. Name directories as they are after links are followed (on a merged-/usr host
  /usr/lib/systemd/system, not /lib/systemd/system, so name both). A directory on the way that is itself a dead link stays an
  error.
- A built-in profile that maps only some of a standard's controls says how many the standard has (`standard_controls`), so that the
  dashboard shows "65 of 188" and marks it partial. Like `area`, it is for reading only and is set only in built-in profiles.
- A check may carry Korean text next to the English: `description_ko`, `rationale_ko`, `remediation_ko` (and `guidance_ko` in `manual`),
  written in natural Korean, not word by word (the terms the project uses: 점검 항목 for a control, 프로파일 for a profile). Where it
  is there, `explain --lang ko`, the dashboard (in Korean), the Markdown and HTML reports and the result's `remediationKo` (and, for a manual check's `guidance_ko`, `reasonKo`) use it;
  where it is not, the English is shown. When you change the English text of a check, change its Korean too, or say so in the pull
  request: the Korean text is not checked against the English by a test (only that it is Korean and has an English original).
- A check that no profile control maps fails `TestBuiltinContent`. A contributor leaves `profiles/`
  alone (mapping a check changes a profile revision, which the maintainer decides) and lists the
  check's ID in the `awaitingProfile` set of `rules/rules_test.go`; the test fails when an entry is
  mapped later or names no check, so the set cannot go stale. The maintainer maps the check and
  removes the entry.

### Writing a collector

- Read the host only through `hostfs` (`h.FS`, `h.Runner`), honor the context, and stay within
  the collector timeout.
- Test it with **fixtures captured from real distributions** (`internal/collect/testdata/`), and
  cover malformed, missing and unreadable input.
- When something cannot be read, return incomplete facts (`Complete: false` with `Skipped`), or
  mark the affected field `Unknown` or `Partial` — never an empty list that would make a check
  pass.
- A file that can hold a secret (community strings, TSIG keys, credentials) goes on the denylist
  in `internal/hostfs`, and only a parser in that package reads it (see `ReadSNMPConfig`,
  `ReadBindConfig`, `ReadShadow`). The parser returns the verdicts a check needs (for a community:
  well-known, short, which source), never the string, and a test proves that a planted secret
  appears in no fact.
- Text files from the host get a fuzz target (`FuzzXxx`) next to their tests: any bytes must give
  facts or an error, never a panic or a long hang. Run one with
  `go test ./internal/collect -run xxx -fuzz '^FuzzXxx$' -fuzztime 60s -fuzzminimizetime 0`: with the default
  minimization a run can sit on one input for a minute and look stuck.
- Say what the collector cannot see (an option on a command line, a second configuration
  directory) in the rule's description, and make what would change the verdict incomplete when
  you can detect it (an override in another file).

## Pull requests

- One logical change per pull request, with tests. Conventional Commits (`feat:`, `fix:`,
  `docs:`, …) in the imperative mood.
- Code, comments, commits and issues are in English. User-facing documents (README, guides) have
  a Korean translation next to them (`*.ko.md`), updated in the same pull request.
- New dependencies need a reason in the pull request; the standard library is preferred.
- Commands, flags, exit codes, the JSON result, `vmsctl.yaml`, the pack format, `/api/v1` and the IDs
  of checks and controls are promised for all of 1.x ([docs/compatibility.md](docs/compatibility.md)):
  a change that breaks one waits for 2.0, and is deprecated first.
- `make test lint` must pass; CI runs the same plus builds for linux/amd64 and linux/arm64 and
  govulncheck.

### Changes made with an AI tool

Use whatever tools you like; the contributor is responsible for the pull request, as for any other. Because such tools can produce a
plausible change quickly, a pull request that was made with one needs:

- A description that says what you ran yourself (`make test lint`, a scan of a real host or image) and what you did not.
- Facts checked against the repository: a sentence in a rule or a doc that names another check, a flag or a version must be true (a reviewer
  will look it up).
- One issue, one pull request. Pull requests that sweep up many open issues at once, or that touch files outside the issue, are closed
  with a request to split them.
- Agreement first, in the issue, for anything that changes how vmsctl decides or what it promises: profiles and their revisions (mapping a
  check into `essentials` or `kisa-2026` is the maintainer's decision, see `awaitingProfile` above), the security invariants, the result
  schema, dependencies and configuration.

A pull request that ignores these may be closed without review. Nothing here depends on who the contributor is: a change is judged by what
it does and how it was checked.

## Reporting bugs and security issues

Open an issue with the distribution, the vmsctl version and, if you can, the facts or files
involved. For anything that could be a vulnerability, follow [SECURITY.md](SECURITY.md) instead.
