# Compatibility

What stays the same across 1.x, so that a CI job, a script, a `vmsctl.yaml` or a policy pack written for
v1.0.0 keeps working with every later 1.x release, and what may change without notice.

[한국어](compatibility.ko.md)

vmsctl follows [semantic versioning](https://semver.org) from v1.0.0. A **breaking change** to anything this page
promises comes only in 2.0. Within 1.x a minor release adds, a patch release fixes. Changes that are allowed but
noticeable are in the release notes.

## What is promised

### Commands, flags and environment variables

The commands (`vmsctl scan`, `vmsctl server token create`, …), their flags and the environment variables
(`VMSCTL_TOKEN`, `VMSCTL_PACK`, `VMSCTL_WEBHOOK_URL`, `VMSCTL_LANG`) keep their names and their meaning. The values a
flag accepts (`--format json`, `--fail-on high`, `--color never`, …) keep theirs.

- **Breaking:** removing or renaming a command, a flag, a variable or an accepted value; changing what one does
  (a default that scans less or fails less, a value that means something else); a flag that becomes required.
- **Not breaking:** a new command, flag, variable or value; a new short form of a flag; a clearer message.

A flag hidden from `--help` (for tests) is not part of the promise.

### Exit codes

| Code | When |
|---|---|
| `0` | Success. For `vmsctl scan`: no control failed or was `ERROR` at or above the `--fail-on` severity |
| `1` | The command ran and found what it is there to find: `vmsctl scan` found such a control, `vmsctl diff --fail-on-regression` found a regression, `vmsctl pack test` found a problem with the pack |
| `2` | A usage error, or the command could not run |
| `130` | Interrupted by SIGINT or SIGTERM |

- **Breaking:** a new exit code; a code given another meaning; a command that exits `1` for something that used to
  exit `0`, other than the checks themselves finding more (see [What is not promised](#what-is-not-promised)).
- **Not breaking:** an error that used to be `2` and is now handled.

### The JSON result

The result of `vmsctl scan --format json` is specified by
[`schema/result-v1.schema.json`](../schema/result-v1.schema.json) and
[ADR 0006](adr/0006-rule-format-evaluation-results.md) §11. Every result of 1.x has `"schemaVersion": 1`.

- **Not breaking:** a new optional field. A reader must ignore fields it does not know. The schema file is updated
  with each such field, and it does not allow fields it does not list, so validate a result against the schema of
  the release that wrote it.
- **Breaking:** removing or renaming a field; changing its type or meaning; a field that was optional becoming
  required; **a new status**. The statuses are closed for schema version 1: `PASS`, `FAIL`, `MANUAL`,
  `NOT_APPLICABLE`, `ERROR` and `WAIVED`. A new status, or a new value of another closed list of the schema
  (severities, OS families, collector access), needs `"schemaVersion": 2`, so it comes only in 2.0.

`vmsctl report` and `vmsctl diff` of any 1.x release read every result of schema version 1, including those of the
releases before v1.0.0 and those of hostlint. A server of 1.x accepts the results of any earlier 1.x release (run the
server at least as new as its hosts).

The JSON of `vmsctl diff --format json` (which `GET /api/v1/diff` also returns) follows the same rules: fields are
added, never removed or changed. It has no published JSON Schema.

The other machine-readable formats keep their shape: SARIF stays SARIF 2.1.0 with a rule per check (`ruleId` is the
check's ID, such as `ssh.permit-root-login`, followed by `#` and a digest when the check ran with parameters other
than its defaults), JUnit keeps a test suite per profile and a test case per control, and the CSV report keeps its
columns and their names (a new column can be added at the end).

### `vmsctl.yaml`

The keys of [`vmsctl.yaml`](configuration.md) (`profile`, `params`, `waivers`, `attestations`, and the keys of a
waiver and of an attestation) keep their names and meaning, and a file that loads in a 1.x release loads in every
later 1.x release with the same effect, as long as the checks, controls and parameters it names exist (they do, see
[IDs](#check-control-and-profile-ids)).

- **Not breaking:** a new optional key. vmsctl rejects keys it does not know, so a file that uses a new key needs
  the release that added it.
- **Breaking:** removing or renaming a key, making an optional key required, or giving a key another meaning.

A waiver or an attestation that names a revision or a digest stops applying when that revision or digest changes.
That is by design (it is how a waiver avoids accepting something nobody looked at), and the scan lists the waivers
and attestations that stopped applying.

### Policy packs

The [pack format](packs.md) `format: 1` (`pack.yaml`, `rules/<area>/<name>.yaml`, `profiles/<id>.yaml`), the keys of
a check and of a profile, the expressions a check is written with, and the facts listed in the
[fact reference](facts.md) are kept: a pack that `vmsctl pack test` accepts in a 1.x release is accepted in every later
1.x release, and its own checks evaluate the same there.

- **Not breaking:** a new key, a new fact or a new field of a fact, a new collector. A pack that uses one sets
  `requires_vmsctl` to the release that added it.
- **Breaking:** removing or renaming a key or a fact, changing what a fact holds, or a new required key. A new pack
  format would be `format: 2`, and 1.x keeps reading `format: 1`.

The limits on what a pack may contain ([How a pack is read](packs.md#how-a-pack-is-read)) can become stricter when
that protects the machine that reads the pack; the release notes say so. The one other thing that a later release refuses: a
control that maps `sysctl.parameter` or another check [that takes its setting from the profile](packs.md#checks-that-take-their-setting-from-the-profile)
without giving it one. v1.5.0 loaded the pack, and the check never applied; now the whole pack does not load.

### The server API

The [read and ingest API](fleet.md#reading-results) under `/api/v1` keeps its paths, its parameters and the fields of
its answers, and so do the protocol of `vmsctl agent`, the tokens (a token made by a 1.x server keeps working with
later 1.x servers) and the fields of the [webhook](fleet.md#notifications) events.

- **Not breaking:** a new path, a new optional parameter, a new field in an answer, a new column at the end of a CSV sheet, a new webhook event. A client must
  ignore fields and events it does not know.
- **Breaking:** removing or renaming a path, a parameter or a field, changing what it means, or a new required
  parameter. Such a change gets a new prefix (`/api/v2`), and `/api/v1` stays for the rest of 1.x.

Names spoken between programs keep the project's old name, as [ADR 0017](adr/0017-rename-to-vmsctl.md) decided, and
keep it for all of 1.x: the HTTP headers `X-Hostlint-*` (the webhook's signature header among them), the signing
domain of results and the token prefixes `hlt_ing_`, `hlt_api_`, `hlt_opr_` and `hlt_adm_` (admin tokens, since 1.2). They are not leftovers to be renamed.

The status and the counts the read API reports are the **server's** verdict: those of the result the host sent, except
that a control a host reported as `FAIL` or `MANUAL` reads `WAIVED` there while a
[waiver kept by the server](fleet.md#waivers-kept-by-the-server) (since 1.2) covers it; `hostStatus` then has what the host
reported. `GET /api/v1/scans/{id}` always returns the document the host sent, unchanged. `vmsctl report --server` has the same
verdict since 1.2, where the server is 1.2 or later; `--no-server-waivers` gives what the hosts reported.

The server's database is migrated by a newer release when it starts. Going back to an older release with the same
database is not supported: a 1.x server refuses to start with a database that a newer release has migrated (exit 2),
and its other server commands refuse it too, so keep a copy (`vmsctl server backup`) before an upgrade, and restore it
to go back. The tables themselves are not an interface: read the API.

### Check, control and profile IDs

The IDs of the built-in checks (`ssh.permit-root-login`), profiles (`kisa-2026`, `essentials`, `stig-ubuntu2204`, `stig-rhel9`) and
their controls (`U-01`, `UBTU-22-255040`), and the names of the checks' parameters (`max_days`), are kept for all of
1.x: they are what waivers, parameters, attestations, pipelines and the server's history refer to.

- **Breaking:** removing or renaming an ID or a parameter, or giving an ID to another subject.
- **Not breaking:** a new check, control, profile or parameter; a check mapped to more controls.

## What is not promised

- **The checks find more.** A check that becomes stricter or more accurate, a new check mapped to an existing
  control, a new revision of a profile: each can make a host that passed fail, and is
  not a breaking change, because finding what was missed is what a release of a security tool is for. The release
  notes say which checks changed. Pin the version (and `--profile`) if a pipeline must not move.
- **What people read.** The table of `vmsctl scan` and `vmsctl diff`, the Markdown and the HTML report, the output of
  `vmsctl explain`, `vmsctl pack show` and `vmsctl server stats`, the dashboard, the error messages and the `text`
  line of a webhook event: their wording, layout, order and colors can change in any release. So can titles,
  descriptions, remediation text and Korean translations of checks and controls. Read the JSON instead.
- **The Go packages.** Everything under `internal/` can change in any release. vmsctl is a command, not a library.
- **Where a release runs.** The supported distributions and versions are those of the
  [README](../README.md); support for one that its vendor no longer maintains can end in a minor release.
- **Anything marked experimental.** Nothing in v1.0.0 is. A later feature whose documentation and `--help` call it
  experimental is outside these promises until the mark is removed.

Security fixes come first: if keeping a promise would leave a hole open, the fix ships in a 1.x release and the
release notes say what changed and why.

## Deprecation

Within 1.x nothing promised here is removed. When something is to go in 2.0:

1. the release that deprecates it says so in the release notes and in the documentation;
2. using it prints a warning on standard error (a flag or a variable), or the answer says so (the API), naming what
   replaces it;
3. it keeps working until 2.0, and the 2.0 release notes list everything that was removed.
