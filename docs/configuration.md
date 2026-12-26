# Configuration

vmsctl runs without configuration. A `vmsctl.yaml` lets you pick the profile, make checks
stricter, accept findings you have decided to live with (waivers), and record a human verdict for
checks only a person can judge (attestations).

[한국어](configuration.ko.md)

```yaml
# The profile to scan with when --profile is not given.
profile: kisa-2026

# Stricter thresholds than the profile's: check ID → parameter → value.
params:
  accounts.password-max-age: {max_days: 60}
  accounts.lockout-threshold: {max_failures: 5}

waivers:
  # Accept the result of one check, on some hosts.
  - check: files.shadow-perms
    reason: Debian's unix_chkpwd reads /etc/shadow through group shadow
    expires: 2027-06-30
    hosts: ["web-*"]
  # Accept a control of the profile.
  - control: U-18
    revision: 15
    reason: Accepted by the security team (SEC-142)
    expires: 2027-01-31

# A recorded human verdict for a MANUAL check. The digests are placeholders: copy the full
# sha256:<64 hex digits> values from the JSON result.
attestations:
  - check: accounts.review-login-accounts
    status: PASS
    digest: sha256:527ee5b7d83f8…           # checks[].digest of a JSON result
    evidence_digest: sha256:c415c5c4f23ba…  # checks[].evidenceDigest of the same result
    by: alice
    at: 2026-11-05
    expires: 2027-02-01
    reason: Reviewed the login accounts with the team
```

## Where vmsctl looks

1. the file given with `--config` (it must exist);
2. `vmsctl.yaml` in the working directory;
3. `/etc/vmsctl/vmsctl.yaml`.

The first one found is used; none is fine. The file belongs to the machine running vmsctl: with
`--root`, it is not read from the mounted filesystem.

`vmsctl scan --no-config` looks for no file at all: the scan has none of its profile, parameters,
waivers and attestations, for a baseline to compare with (policy packs from `--pack` or
`VMSCTL_PACK` still load). It cannot be given with `--config`, or with `--push`: a server would
take the baseline as the host's latest result.

Waivers can hide findings, so vmsctl refuses a file that someone else could have planted or
changed: it must be a regular file owned by root or by the user running vmsctl, and not
writable by group or others. Running `sudo vmsctl scan` in a directory with a `vmsctl.yaml`
that you own fails for this reason; make root its owner (`sudo chown root: vmsctl.yaml`).

The file is read strictly. Unknown keys, checks, controls and parameters are errors, so a typo
never drops a waiver silently. `--profile` on the command line wins over `profile:`.

## Parameters

Some checks have thresholds, declared under `params` in the check's file in [rules/](../rules/)
(for example `max_days` in `rules/accounts/password-max-age.yaml`). The profile sets the
values it requires; `params:` in `vmsctl.yaml` can override integer parameters, but only in
the stricter direction (`stricter: lower` or `higher` in the check). A weaker value is an error
that points you to waivers, so a `PASS` always means at least the profile's thresholds.

Results evaluated with overridden parameters are marked `customized` in the JSON result.

## Waivers

A waiver accepts a result for a reason, until it expires. The check still runs: the result is
reported as `WAIVED` with the reason, and keeps its original status and evidence.

| Key | Meaning |
|---|---|
| `check` or `control` | Exactly one: a check ID, or a control ID of the profile being scanned (or of the one `profile` names) |
| `reason` | Required. Why the result is accepted |
| `expires` | Required. The last day the waiver applies, `YYYY-MM-DD` (UTC) |
| `revision` | Control waivers only, required: the profile revision the waiver was written for |
| `profile` | Control waivers only: the profile of the control, required when several scanned profiles (`-p` repeated) have a control with this ID. A waiver that names a profile the scan does not use (an agent's job for another profile, say) is checked against that profile and not applied, so one file can hold the control waivers of every profile; one for a pack's profile is checked when a pack is loaded |
| `digest` | Control waivers of a [policy pack](packs.md)'s profile only, required: the digest of the profile the waiver was written for (a pack author can change what a control maps without changing the revision); the validation error and the result give it |
| `hosts` | Hostname globs such as `web-*`; the waiver applies to every host when `hosts` is left out or is an empty list (`hosts: []`) |
| `errors` | Check waivers only: `true` to also accept `ERROR`: a deliberate decision that the check cannot run there |

- A waiver changes `FAIL` and `MANUAL` results, and `ERROR` only with `errors: true`. `PASS`
  and `NOT_APPLICABLE` stay as they are. An `ERROR` whose reason says that the evaluation of the
  check panicked is a bug of vmsctl to report, and no waiver covers it.
- A control waiver applies to the control's combined result. It does not apply while any of the
  control's checks is `ERROR`, and it stops applying when the profile's revision changes, so
  checks added to the control later are not accepted without a look. The validation error for
  a missing `revision` tells you the current one.
- Expired and stale waivers stop applying. The scan lists them: below the summary in the table,
  and under `waivers` in the JSON result.

The [dashboard](fleet.md#dashboard) writes control waivers for you. Open a failing control on a host's page (or a control's page,
for every host that fails it), click *Write a waiver*, give the reason and the last day, and copy the waiver it shows into this
file. It takes the profile revision, and a pack profile's digest, from each host's latest result, writes one waiver for each
revision, and limits each to its hosts by name, with any glob characters in a name escaped. This saves nothing on the server and
changes nothing on the hosts: the waiver applies from the next scan that reads the file. Host names are what the hosts
reported, so read the waiver before you paste it. To accept a finding for the whole team without a file on the host, use a
[waiver kept by the server](fleet.md#waivers-kept-by-the-server); the dashboard writes one of those out for this file too.

## Attestations

Some checks only list what a person has to judge (the accounts that can log in, the time
servers in use). They are `MANUAL`. After you have looked, an attestation records your verdict,
`PASS` or `FAIL`, and the control follows it. The result keeps `originalStatus: MANUAL`, says
`statusSource: attested`, and carries who attested, when, and why.

An attestation is not a blanket exception. It is bound to what you looked at:

- `digest` is the digest of the check's logic. It changes when a vmsctl release changes the check.
- `evidence_digest` is the digest of the full value the check shows (not the truncated evidence in
  the report). It changes when the accounts, servers or files it lists change.
  The rotated copies of a log with the name that logrotate gives by default (`.1`, `.2.gz`, `-20261226`) or `.old` are listed under the
  name of the log, once for each owner, group and mode (`files.review-log-files`), so a rotation that keeps these does not change it. The ports that the RPC services of an NFS server take at random (`services.review-network-access`) do: set
  them, for example in `/etc/nfs.conf`.

Read both from a scan's JSON result (`vmsctl scan --format json`): `checks[].digest` and
`checks[].evidenceDigest` of the check. A check that shows nothing has no `evidenceDigest`; leave
`evidence_digest` out, and the attestation applies until it expires.

| Key | Meaning |
|---|---|
| `check` | Required. A check ID; only a check that is `MANUAL` can be attested |
| `status` | Required. `PASS` or `FAIL` |
| `digest` | Required. The check's `digest` |
| `evidence_digest` | Required for a check that shows a value; leave it out for a check that shows nothing |
| `by` | Required. Who looked |
| `at` | Required. The day of the verdict, `YYYY-MM-DD` |
| `expires` | Required. The last day it applies, `YYYY-MM-DD` (UTC) |
| `reason` | Required. What you checked and why the verdict holds |
| `hosts` | Hostname globs such as `web-*`; every host when left out or an empty list (`hosts: []`) |

- An attestation applies to `MANUAL` results only. If the check is `ERROR`, `FAIL` or `PASS`, it
  is not applied.
- It stops applying when it expires, when the check changes (including when it starts or stops
  showing a value), when the observed value changes, or when the value could not be fully observed
  on this host. An attestation dated in the future does not apply yet. The scan lists such attestations (below
  the summary in the table, and under `attestations` in the JSON result), so a stale one is never
  silently ignored.
- Attestations apply before waivers: an attested `FAIL` can still be waived.
- Like waivers, they hide findings, so the file must be owned by root or the invoking user and
  not writable by others.
