# Policy packs: your own checks and profiles

A policy pack is a directory with your own checks and profiles, in the format of vmsctl's built-in
content. It lets a team check its own standard (an internal baseline, a customer's requirements, one more
thing to look at in `/etc`) without forking vmsctl. [ADR 0012](adr/0012-policy-packs.md) has the decisions
behind it.

[한국어](packs.ko.md)

```sh
vmsctl pack test ./acme-pack                 # load it, run the tests of its checks
vmsctl pack show ./acme-pack                 # what it does, for the person who reviews it
vmsctl scan --pack ./acme-pack -p x-acme-baseline
vmsctl scan --pack ./acme-pack -p kisa-2026 -p x-acme-baseline   # both, in one scan
```

## What a pack can and cannot do

A pack adds **no capability**. Its checks are the same declarative YAML with the same CEL expressions
as the built-in ones, evaluated against the facts the compiled-in collectors produce. It cannot add a
collector, a fact, a command or a function, so it cannot run anything, and it cannot read the contents of
anything a built-in check cannot read: the sensitive-path denylist applies to it unchanged.

It is **trusted like `vmsctl.yaml`, not sandboxed against a hostile author**. A pack chooses what is shown
as evidence (the names, owners and modes a file check lists, and any fact its expressions render), which
collectors run, and, through its profile, which checks count and at which severity. So read it with
`vmsctl pack show` before you use a pack you did not write, and use packs of people you trust.

vmsctl holds a pack to more than the built-in content, so that it cannot make a result look better than
it is:

- the area of every check starts with `x-` (`x-acme.motd-owned-by-root`) and the ID of every profile starts
  with `x-` (`x-acme-baseline`): a result's check reference tells a pack's check from a built-in one, and
  nothing collides with built-in content or with another pack;
- a profile may not take the title of another profile;
- a parameter a profile sets for a check is as strict as the check's default or stricter (to accept a weaker
  setting, write a check of your own); other kinds of parameters have to keep their default, except those that
  [only a profile sets](#checks-that-take-their-setting-from-the-profile);
- a control is raised to the severity of the checks it maps, because `--fail-on` gates on the severity of
  the control (the scan says so);
- a file check lists at most 10 paths, with at most 2 wildcard elements each, none under `/proc`, `/sys` or `/dev`, and names them itself, not through
  parameters;
- the `remediation` of a check has no control characters, only line breaks and tabs: that of a failed check is shown in the JSON result, as SARIF help, in the HTML
  report and in the dashboard, as well as by `vmsctl explain`, so it is text and nothing else;
- every check needs a PASS test, a FAIL test and a test where its input is absent, unavailable or incomplete,
  as the built-in checks do (ADR 0006).

## Layout

```text
acme-pack/
  pack.yaml
  rules/x-acme/motd-owned-by-root.yaml     # one check, rules/<area>/<name>.yaml; the ID is x-acme.motd-owned-by-root
  profiles/x-acme-baseline.yaml            # one profile, profiles/<id>.yaml
```

`pack.yaml`:

```yaml
format: 1                  # the version of the pack format
name: acme                 # kebab case; results name the pack by it
version: 1.2.0             # letters, digits and . _ + -
description: Acme's baseline            # optional
requires_vmsctl: v0.27.0                # optional: the oldest release the pack works with
```

Checks and profiles are written as described in [CONTRIBUTING](../CONTRIBUTING.md#how-a-check-is-built)
and in the [rule reference](rules.md); [`examples/policy-pack`](../examples/policy-pack) is a small working
pack. `vmsctl pack facts` lists the facts a check can read, and the [fact reference](facts.md) describes them. A macro
(`map`, `filter`, `exists` and so on) goes over a map in the order of its keys, so the same facts always give the same verdict.
A profile can map built-in checks and your own:

```yaml
id: x-acme-baseline
revision: 1
title: Acme baseline
controls:
  - id: ACME-01
    title: Root does not log in over SSH
    severity: high
    checks: [ssh.permit-root-login, ssh.match-permit-root-login]
  - id: ACME-02
    title: Passwords are long and expire within 60 days
    severity: high
    checks: [accounts.password-min-length, accounts.password-max-age]
    params:
      accounts.password-max-age: {max_days: 60}
  - id: ACME-03
    title: The login banner belongs to root
    severity: low
    checks: [x-acme.motd-owned-by-root]
  - id: ACME-04
    title: Nobody can load another kernel into the running system
    severity: medium
    checks: [sysctl.parameter]
    params:
      sysctl.parameter: {name: kernel.kexec_load_disabled, value: "1"}
```

Bump `revision` when you change a profile.

Some built-in checks leave a case to another one, and then do not apply: their description names it. Map both in the control.
`services.no-telnet`, `services.no-r-services` and the other checks of legacy services, for example, leave a port of a container to
`services.review-published-ports`.

### Checks that take their setting from the profile

Six built-in checks ask for nothing until a profile says what: they save you from writing a check of your own for one more
kernel parameter, sshd keyword or service.

| Check | What the profile gives it |
|---|---|
| `sysctl.parameter` | `name` and `value` of a kernel parameter |
| `ssh.setting`, `ssh.match-setting` | `setting`, an sshd keyword, and `pattern`; a second one in `setting_2` and `pattern_2` |
| `services.unit-active` | `unit`, the systemd unit that must be running |
| `accounts.lockout-setting` | `setting` of faillock.conf, and `pattern` |
| `accounts.pwquality-file-setting` | `setting` of pwquality.conf, `min` or `max` or both, and `file` when only one file counts |

`vmsctl explain sysctl.parameter` and the [rule reference](rules.md) say which of the parameters are required and which names a
check knows. A pack does not load when a required one is missing or when a name is not in the list: a misspelled keyword would
otherwise be found nowhere, and pass. The list of sshd keywords leaves out those that hold a command or an environment
(`ForceCommand`, `SetEnv` and others), because the evidence shows values.

A `pattern` is a regular expression ([RE2](https://github.com/google/re2/wiki/Syntax)) of at most 200 characters that the whole value has to match; the
sshd checks take no notice of case. Write an sshd pattern for every spelling of the value: a running server says what `sshd -T` prints, but a
`Match` block, a mounted root and an image have what is in the file. Two are always the same: `LoginGraceTime` and `ClientAliveInterval`
are in seconds (`60` for `1m`), and `PermitRootLogin without-password` is `prohibit-password`. Map `ssh.setting` and `ssh.match-setting` together, as a `Match` block can change what the first one looks at.

A control says what its parameters ask for, and nothing stops a pack from asking for too little (`pattern: ".*"`): `vmsctl pack show`
lists the parameters of every control, for whoever reviews the pack. A vmsctl that does not have this yet refuses such a pack; say which
release it needs in `requires_vmsctl`.

## Using a pack

`vmsctl scan --pack DIR` (repeatable; also `VMSCTL_PACK`, a list of directories separated like `PATH`)
loads the pack next to the built-in content; `--profile` selects a profile of the pack, and can be repeated to
scan several profiles at once (the checks they share are evaluated once). A pack that is loaded and none of
whose profiles is selected is an error, not a scan that quietly ignores it. The pack is read from the machine
that runs vmsctl, never through `--root` or `--image-tar`, and never found by itself in the current directory.

The result says which pack it came from: `scan.packs` has its name, version and digest (the SHA-256 over the
sorted paths and contents of the files that were read). `vmsctl diff` and `vmsctl report` warn when two
results used different packs, or the same profile revision with another content.
`vmsctl.yaml` can refer to a pack's checks and controls (parameters, waivers). A waiver of a control of a
pack's profile names the digest of the profile (`digest:`, shown in the error that asks for it, in the result
and by `pack show`). The digest covers what the control maps and what the pack's own checks that it maps do, because a pack
author can change either without changing the revision.

`--verify-pack` runs the tests of the pack's checks before the scan and refuses to scan with a pack that
fails them. Tests catch mistakes, not malice (the author writes the logic and the tests), and they cost time
on every host, so they belong to the pack's own CI: run `vmsctl pack test` there.

`--push` works with a pack: the result names the pack (name, version and digest) and the fleet server keeps it as it keeps
any result (docs/fleet.md). The pack's profile is one the dashboard can choose, and the host's page names the pack. The
server does not know the pack's content, so the pages of a control show what the result carries (title, severity, status)
and not the "what it checks" text. A pack is the choice of the host, like a profile and its waivers.

## How a pack is read

The pack is read from a directory anyone with the right to write there could have changed, so it is read
carefully: through a root that cannot be left (no symbolic link is followed), every directory and file owned by root
or by you and not writable by group or others (`chmod -R go-w`), nothing but `pack.yaml`, `rules/<area>/<name>.yaml`
and `profiles/<id>.yaml` (any other file is an error, not something that is skipped), at most 4 MiB, 256 KiB per
file, 300 checks, 50 profiles and 200 entries per directory. Each file is opened once, and what is hashed
is what is parsed. Running `sudo vmsctl scan --pack ./pack` over files of another user, a container as root over a
CI workspace of another user, and a Kubernetes ConfigMap (a farm of links) are refused for that reason: copy the pack
to a place you own.

## The format is stable from v1.0

From v1.0 the pack format (`format: 1`), the keys of checks and profiles, the expressions and the facts of the
[fact reference](facts.md) stay compatible for all of 1.x: a pack that works with one 1.x release works with every
later one. [Compatibility](compatibility.md#policy-packs) says what may still be added and what waits for 2.0.
Before v1.0 they could change in a minor release. `requires_vmsctl` keeps a pack from running on a release that is
too old, such as one without a fact the pack reads. Before v0.27.0
the key was `requires_hostlint`; since v1.0.0 a manifest that has it is refused, with the new key to use.
