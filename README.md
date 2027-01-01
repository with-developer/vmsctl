<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/brand/logo-dark.svg">
    <img alt="vmsctl" src="docs/brand/logo-light.svg" width="360">
  </picture>
</p>

<h3 align="center">Know how hardened your Linux servers are, with the evidence behind every verdict.</h3>

<p align="center">
  <a href="https://github.com/with-developer/vmsctl/releases/latest"><img alt="Latest release" src="https://img.shields.io/github/v/release/with-developer/vmsctl?label=release&color=4a5bd4"></a>
  <a href="https://github.com/with-developer/vmsctl/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/with-developer/vmsctl/actions/workflows/ci.yml/badge.svg"></a>
  <a href="https://pkg.go.dev/github.com/with-developer/vmsctl/cmd/vmsctl"><img alt="Go Reference" src="https://pkg.go.dev/badge/github.com/with-developer/vmsctl/cmd/vmsctl.svg"></a>
  <a href="LICENSE"><img alt="License: Apache-2.0" src="https://img.shields.io/badge/license-Apache--2.0-blue"></a>
</p>

<p align="center">
  <a href="https://with-developer.github.io/vmsctl/demo/"><b>Live demo</b></a> ·
  <a href="#try-it-in-30-seconds">Try it</a> ·
  <a href="docs/README.md">Docs</a> ·
  <a href="docs/compatibility.md">Stability</a> ·
  <a href="README.ko.md">한국어</a>
</p>

vmsctl reads a Linux host's security configuration and reports a result for every control of a hardening
standard: Korea's **KISA** CII Unix guide, the US **DISA STIG** for Ubuntu 22.04 and RHEL 9, a short **essentials** baseline,
or your own policy. One static binary, read-only, and it never guesses a PASS. A server collects the results of
the whole fleet into a dashboard.

![A tour of the vmsctl dashboard: the overview with the pass rate and what to fix first, its Start fixing button, the fix order from one control to the next with the hosts that fail each, one of those hosts with its evidence and what changed since its previous scan, the matrix, whole and then with the controls of one area, the waivers with one of them open, and the overview in Korean](docs/demo/dashboard-tour.gif)

## Try it in 30 seconds

```sh
curl -fsSLO https://raw.githubusercontent.com/with-developer/vmsctl/v1.13.0/install.sh
sudo sh install.sh -v v1.13.0     # verifies the checksum and, with cosign, the signature
sudo vmsctl scan                 # the KISA guide, with the evidence and a fix for every failure
vmsctl server demo               # the dashboard with a made-up fleet: open the address it prints
```

No host at hand? Open the [live demo](https://with-developer.github.io/vmsctl/demo/) in your browser.

## Why vmsctl

<table>
<tr>
<td width="50%" valign="top">

**🔎 Evidence, not just a verdict**<br>
The value, the file and the line it came from, and whether it was set or a default. Every failure comes with how to
fix it, in English or Korean.

</td>
<td width="50%" valign="top">

**🚫 No guessed PASS**<br>
What cannot be decided is `ERROR` or `MANUAL`. Settings are read the way the programs read them: PAM like libpam,
`login.defs` like shadow-utils, shell files like bash.

</td>
</tr>
<tr>
<td valign="top">

**🔒 Read-only, one binary**<br>
Rules are data, not scripts. A scan cannot change the host, connects to nothing unless told to push, and secrets never reach
the result.

</td>
<td valign="top">

**📦 Hosts, disks and images**<br>
The running system, a root filesystem mounted elsewhere, or a container image straight from `docker save`:
nothing is mounted or run.

</td>
</tr>
<tr>
<td valign="top">

**🖥️ A dashboard for the fleet**<br>
Hosts push their results; the server never connects to a host. What to fix first, trends, regressions, a matrix
of every control on every host, signed results.

</td>
<td valign="top">

**⚙️ Made for pipelines**<br>
JSON with a schema, SARIF, JUnit, Markdown and CSV, an exit code that follows the severity you choose, and a
[GitHub Action](docs/ci.md).

</td>
</tr>
</table>

## Standards

| Standard | Controls | What vmsctl decides |
|---|---|---|
| [KISA CII technical vulnerability guide](docs/kisa.md), 2026 edition (Unix) | 67 (U-01–U-67) | 39 in full, 17 in part; 11 are a person's call, with the facts to review |
| [DISA STIG for Ubuntu 22.04](docs/stig.md) (V2R10) | 76 of 191 | the controls a scan can decide; the rest need a person or another tool |
| [DISA STIG for RHEL 9](docs/stig.md#rhel-9) (V2R10), also for Rocky Linux 9 and AlmaLinux 9 | 405 of 445 | the controls vmsctl can decide so far; the rest is not checked yet |
| `essentials`: what most hardening guides agree on | 32 (ES-01–ES-32) | most in full; a few also list what a person should review (admin groups, set-ID programs, firewall rules) |
| Your own policy as a [pack](docs/packs.md) | yours | the same YAML checks, tested with `vmsctl pack test` |

239 checks behind them, each in the [rule reference](docs/rules.md). Titles and descriptions are vmsctl's own;
profiles reference control IDs only.

## What a scan looks like

![Animated terminal: vmsctl scan lists failed controls with the evidence behind each](docs/demo/scan.gif)

```text
$ sudo vmsctl scan
vmsctl v1.13.0 · kisa-2026 · web-01 (Debian GNU/Linux 12 (bookworm))

✗ FAIL   U-01   Restrict direct remote root login [high]
    ✗ ssh.permit-root-login — SSH does not allow direct root login
        "yes" (explicit); expected one of [no]  /etc/ssh/sshd_config:33
? MANUAL U-07   Remove unneeded accounts [low]
    ? accounts.review-login-accounts — Review accounts that can log in
        root (uid 0, /bin/bash)
✗ FAIL   U-18   Ownership and permissions of /etc/shadow [high]
    ✗ files.shadow-perms — /etc/shadow is owned by root and readable by root only
        /etc/shadow: root:shadow 0640 — mode 0640 exceeds 0400
✗ FAIL   U-52   Telnet is off [medium]
    ✗ services.no-telnet — Telnet is not started
        telnet (inetd, /usr/sbin/telnetd) at /etc/inetd.conf:42
...

kisa-2026: 67 controls — 10 FAIL, 11 MANUAL, 29 PASS, 17 NOT_APPLICABLE
```

Abridged, from a Debian 12 container with `PermitRootLogin yes` and an inetd telnet service added. `--lang ko` (or
`VMSCTL_LANG=ko`) shows the titles of controls and checks in Korean.

## The dashboard

| How the fleet is doing, and what to fix first | A host: its controls, and beside them the evidence and the fix |
|---|---|
| ![The overview: a pass rate of 53 percent, 56 with the top three fixed, the results by status, what to fix first with how many hosts fail it and what each fix adds, and recent changes](docs/demo/dashboard-overview.png) | ![A host: the list of its controls, and the chosen one with its evidence and how to fix it](docs/demo/dashboard-host.png) |
| **Every control on every host** | **The order to fix in: the hosts that fail a control, and its fix (also as CSV)** |
| ![The matrix: a row for each host, a column for each control, by area](docs/demo/dashboard-matrix.png) | ![The fix order: the failing controls with what each fix adds to the pass rate, and the chosen one with its hosts and how to fix it](docs/demo/dashboard-fix.png) |
| **A failure you accept: a waiver for `vmsctl.yaml`, to copy** | **Or for the whole team: waivers kept by the server** |
| ![A failed control of a host with its evidence, its fix, and a waiver ready to copy](docs/demo/dashboard-waiver.png) | ![The waivers: two that need another look, then those in force, each a line with its reason, hosts and days left, and one open with its three hosts](docs/demo/dashboard-waivers.png) |
| **Images from CI: one history per image, a tag for every build** | |
| ![The images, each with its latest tag, pass rate and trend](docs/demo/dashboard-images.png) | |

*Failed* on these pages is the `FAIL` of the command line, and so on for the other results. English and Korean, light and
dark, fits a phone. A host can be compared with another, and an agent on a host scans
on request (it dials out). How it works: [docs/fleet.md](docs/fleet.md).

## Install

| How | |
|---|---|
| `install.sh` | Shown above. Linux amd64 and arm64; verifies the SHA-256 and, when `cosign` (v2.4.2 or later) is installed, the Sigstore signature |
| `.deb`, `.rpm` | On every [release](https://github.com/with-developer/vmsctl/releases), with SBOMs and build provenance (`gh attestation verify FILE -R with-developer/vmsctl`) |
| Container | `docker run --rm -v /:/host:ro ghcr.io/with-developer/vmsctl:1.13.0 scan --root /host` ([docs/container.md](docs/container.md)) |
| Go | `go install github.com/with-developer/vmsctl/cmd/vmsctl@latest` (Go 1.26+; the server then has no dashboard) |

Supported: Ubuntu 22.04, 24.04 and 26.04, Debian 12 and 13, RHEL-compatible 9 and 10 (Rocky Linux, AlmaLinux) and
Amazon Linux 2023, each scanned stock and hardened in CI (CentOS/RHEL 7 too, best-effort); other versions are scanned
best-effort and marked as such.
Run it as root: without it, checks that need protected files such as `/etc/shadow` report `ERROR`.

## Common commands

```sh
sudo vmsctl scan --profile essentials --format json --output web-01.json   # another standard, as JSON
sudo vmsctl scan --root /mnt/image                                         # a mounted disk or snapshot
docker save app:1.4 -o app.tar && vmsctl scan --image-tar app.tar --fail-on high   # a container image in CI
vmsctl explain U-02 --lang ko                     # what a control checks and how to fix it, in Korean
vmsctl diff before.json after.json                # what got worse, what got fixed
vmsctl report results/*.json -o report.html       # one offline HTML report for many hosts
vmsctl server run --db /var/lib/vmsctl/server.db --listen :8443   # the fleet server (docs/fleet.md)
sudo VMSCTL_TOKEN=hlt_ing_... vmsctl scan --push https://vmsctl.example.org:8443 --pin sha256/...   # a host sends its result
```

`--pin` is the pin the server printed, for its self-signed certificate; leave it out when the server has a certificate
from a public CA. Every flag is in `vmsctl help scan` and in the [command reference](https://pkg.go.dev/github.com/with-developer/vmsctl/cmd/vmsctl); thresholds and accepted findings (waivers) go in
[`vmsctl.yaml`](docs/configuration.md).

| Result | Meaning |
|---|---|
| `PASS` | Met, and the evidence shows why |
| `FAIL` | Not met; the evidence lists what fails |
| `MANUAL` | A person has to decide; the facts to review are shown |
| `NOT_APPLICABLE` | Does not apply (the service is not installed, say) |
| `ERROR` | Could not be decided reliably; the reason is shown |
| `WAIVED` | A `FAIL` or `MANUAL` someone accepted, with a reason and a last day; the original result is kept |

Exit status: 0 when no control at or above the `--fail-on` severity failed or was `ERROR`, 1 when one did, 2 for a
usage error or a scan that could not run, 130 when interrupted.

## Principles

1. **Observation only.** No code path changes the scanned host ([ADR 0004](docs/adr/0004-observation-only.md)).
2. **Secrets never leave the host.** Password hashes, keys and tokens are never in a result, a log or an error.
3. **No false PASS** ([ADR 0006](docs/adr/0006-rule-format-evaluation-results.md)).
4. **Clean-room content.** Our own words; standards are referenced by control ID.
5. **Boring to install and run.**

Every collector is tested with files captured from real distributions, every supported distribution is scanned in
CI, and the parsers of untrusted input are fuzzed every week.

How it compares with Lynis, OpenSCAP and Wazuh, and when to pick them instead: [docs/comparison.md](docs/comparison.md).

## Stability

vmsctl 1.x keeps its commands, flags and exit codes, the JSON result format, `vmsctl.yaml`, the pack format, the
server API (`/api/v1`) and the IDs of checks and controls. New checks may turn a PASS into a FAIL; that is what a
release is for, and the release notes say so. The details: [docs/compatibility.md](docs/compatibility.md).
Coming from hostlint: [docs/migrating-from-hostlint.md](docs/migrating-from-hostlint.md).

## License

[Apache-2.0](LICENSE)
