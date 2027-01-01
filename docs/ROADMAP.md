# Roadmap

High-level plan. Day-to-day work is tracked in GitHub milestones and issues; this file changes
only when direction changes (record why in an ADR).

## v0.1 — Standalone CLI

**Goal:** download one binary, run `vmsctl scan`, get a trustworthy per-control report.
**Scope:** Ubuntu 22.04/24.04/26.04, Debian 12/13, RHEL-compatible 9/10 (Rocky Linux,
AlmaLinux), Amazon Linux 2023, and CentOS/RHEL 7 (best-effort: past end-of-life, but still common among Korean
compliance targets); KISA CII Unix profile, 2026 edition (U-01–U-67, see ADR 0007). Other
versions of these families are scanned best-effort and marked as such in results. CentOS 6 is
out of reach — Go binaries need Linux 3.2 or later.

Work breakdown — each item becomes an issue in milestone `v0.1.0`:

1. **Scaffold & CI** — Go module, CLI skeleton (`vmsctl version`), Makefile, golangci-lint,
   GitHub Actions (test, lint, build, govulncheck), branch protection on `main`.
2. **Design: rule format, evaluation and result schema** (ADR) — rule YAML, expression language,
   collector interface, statuses (`PASS` `FAIL` `MANUAL` `NOT_APPLICABLE` `ERROR` `WAIVED`),
   control aggregation, versioned JSON result schema (host identity, scan ID, rule/profile versions).
3. **Host access layer** — rooted filesystem (`--root`), fixed-argv command runner with recorded
   outputs for tests, OS detection, sensitive-path denylist.
4. **Engine** — load and validate embedded rules/profiles, lazy collectors with timeouts,
   evaluation; failures become `ERROR` results, never crashes.
5. **Collectors: config and accounts** — file metadata, key/value configs, effective sshd config,
   login.defs, PAM/pwquality/faillock (pam_tally2 on EL7), accounts (passwd/group/shadow
   aging — never hashes).
6. **Collectors: packages, services, filesystem** — dpkg/rpm, systemd (degrades gracefully
   without systemd), inetd/xinetd, SUID/SGID, world-writable and unowned files (bounded walks),
   listening sockets.
7. **KISA profile: accounts** — U-01–U-13.
8. **KISA profile: files and directories** — U-14–U-33.
9. **KISA profile: services, patching, logging** — U-34–U-67. Controls that cannot be automated
   are `MANUAL` with guidance.
10. **`vmsctl scan` output** — terminal table, JSON, SARIF, JUnit; `--profile`, `--format`,
    `--output`, `--fail-on`, exit codes; golden-file tests.
11. **`vmsctl report`** — merge many hosts' JSON into one self-contained HTML report
    (hosts × controls matrix, drill-down, works offline).
12. **Config file** — `vmsctl.yaml`: profile selection, stricter parameters, waivers with reason
    and expiry, and attestations.
13. **Container e2e matrix** — Docker-based end-to-end tests per supported distro (including
    `centos:7`) with hardened and default fixtures and golden results, in CI.
14. **Release pipeline** — GoReleaser (linux amd64/arm64), checksums, cosign keyless signing,
    SBOM, .deb/.rpm, install script. The first public release required the owner's approval.
15. **Docs** — README (EN) with a demo GIF, Korean translations of user-facing docs
    (`*.ko.md`), generated rule reference, CONTRIBUTING (how to write a check), SECURITY.md,
    and a CI check that flags English user docs changed without their `.ko.md`.
16. **Landing page** — project site on GitHub Pages (no custom domain without the owner's
    approval).

## Fleet mode

**Phase 1 shipped ([ADR 0010](adr/0010-fleet-server-and-dashboard.md)):** `vmsctl server` (SQLite, tokens, a
hash-chained audit table, sessions) with an embedded web dashboard, `vmsctl push` and `vmsctl scan --push` (hosts
send results; the server has no channel to them), `vmsctl diff`, retention, backup, host administration,
`vmsctl server demo`, signed results (v0.10: a per-host Ed25519 key, so the stored records are evidence even
against a compromised server) and a webhook for regressions and silent hosts (v0.11).

**Also shipped:** scanning container images from a `docker save` or OCI archive (v0.12), a GitHub Action (v0.13),
the `essentials` profile (v0.14; kernel parameters in revision 2, v0.17), policy packs, your own checks and profiles
(v0.15), a Markdown output and a job summary in the Action (v0.16), `vmsctl explain` and `vmsctl pack facts` (v0.18),
fix hints in the results (v0.21), a firewall and automatic updates in `essentials` (revision 3), policy-pack and image results in the fleet server (ADR 0016), a container image of every release (ghcr.io, [docs/container.md](container.md)), a profile selector in the dashboard (v0.19) and the outbound agent for on-demand scans with an operator scope
(v0.20, [ADR 0014](adr/0014-the-outbound-agent.md)). The project was renamed from hostlint to vmsctl in v0.27
([ADR 0017](adr/0017-rename-to-vmsctl.md), [migration guide](migrating-from-hostlint.md)).
Korean guidance (what a check looks at, why, how to fix it) for every built-in check, in `explain --lang ko`, the reports, the
CSV and the dashboard (v0.33), and Korean webhook text.
The dashboard redesigned around what to do next (v0.43–v0.48): what to fix first with what each fix adds to the pass rate, recent
changes, what changed on a host since its previous scan, controls grouped by the standard's areas, a card for each standard, marks
on the trend for the days controls got worse or were fixed, a remediation page, and a top bar.
Fix text and titles a host cannot change: the fix of a built-in check, and the titles and severity of a built-in control,
come from the rules everywhere a result from elsewhere is shown (v0.48–v0.51, ADR 0018, 0019, 0021, 0022). One HTML report of a
fleet server's hosts, made on the auditor's machine with `vmsctl report --server` (v0.52).
Filters for severity and area on the control list and the matrix, and on the remediation page the checks that fail on each
host (v0.53–v0.57); a host compared with another host, a faster server (2,000 hosts, each page under half a second) and the
remediation plan as a CSV sheet (v0.58–v0.59).
The DISA STIG for Ubuntu 22.04 as the profile `stig-ubuntu2204` ([docs/stig.md](stig.md)): 27 controls in v0.41, 65 with the
audit rules in v0.42, 76 in v1.0.0, of V2R10 after v1.4.2. An overview and a host list that no longer rank every stored scan (v0.59.1); webhook events that
link to the host in the dashboard, and an Action that pulls an image the runner does not have (v0.60); a guide to the KISA profile
([docs/kisa.md](kisa.md), v0.60.1).
In v1.0.0: a control waiver for another profile is checked against that profile instead of failing the scan, so one
`vmsctl.yaml` holds the waivers of every profile an agent scans; the dashboard writes a control waiver for `vmsctl.yaml` to copy;
the command's documentation on pkg.go.dev; the parsers fuzzed every week; the hostlint names dropped
([migration guide](migrating-from-hostlint.md)).

## v1.0.0 — Stable

From v1.0.0 vmsctl follows semantic versioning. [docs/compatibility.md](compatibility.md) states what every 1.x release keeps
compatible (commands and flags, exit codes, the JSON result, `vmsctl.yaml`, policy packs, the server API, check and
control IDs) and what may change.

## v1.1.0

Fixes for the fleet server (a deleted host's host and scan IDs are never given out again; a stop waits for the running
requests) and the file checks (the names their programs skip, such as hidden files in drop-in directories, are left out),
and the `skip_names` key for the `file` checks of policy packs.

## v1.1.1

Fixes: a sysctl parameter that a hidden file in a sysctl.d directory changes is left undecided on a mounted root,
since systemd-sysctl skips such files and procps reads them (it could PASS before); and a stop of the fleet server
ends the agents' long polls at once, so it no longer waits out its grace and exits with an error.

## v1.2.0

Waivers kept by the fleet server ([ADR 0023](adr/0023-waivers-on-the-server.md)): made and revoked in the dashboard, over the
API with an `admin` token, or on the server's command line; followed by the webhook, the CSV sheets and
`vmsctl report --server`. The dashboard's `vmsctl.yaml` waiver (v1.0.0) stays, also as the export of a server waiver.
Fixes: a sysctl parameter that `systemd-sysctl` and `sysctl --system` set differently on a mounted root is left undecided,
and `vmsctl report` shows how to fix a failed check.

## v1.2.1

Fixes: `vmsctl server verify` no longer stops, or reports results as changed, when results come and go while it runs, when
a host starts to send a host ID, or when a stored document was emptied; a prune that stops half way records what it
deleted; `install.sh` says which cosign it needs when an old one cannot read the signature; and the Action's description
is short enough for the GitHub Marketplace.

## v1.3.0

The dashboard redesigned page by page (#520); every address, filter and token works as before.

- **One design system** ([web/DESIGN.md](../web/DESIGN.md)): colour is for a status only, and a status is a colour, a sign and a name (*Failed*
  for `FAIL`). A menu beside the page with five entries; the fix order and the matrix are views of the controls.
- **The overview** in one panel, what to fix first with the hosts that fail it, and the twelve hosts with the lowest pass rate by area. With
  2,000 hosts it shows in about half a second instead of one, and its 30-day trend after four weeks in under 0.3 seconds instead of 4 to 6
  ([ADR 0025](adr/0025-reported-statuses-in-memory.md)).
- **A host**: the list of its controls beside the chosen one, with its evidence, fix and waivers; what changed and the history are tabs.
- **The controls**: the hosts that fail a control beside how to fix it, on its own page and in the fix order, which goes on to the next; a denser
  list, with a filter for errors; the areas marked on the matrix, whose KISA columns all fit from 1280 px.
- **The lists and the waivers**: denser lists of hosts and images, a filter by label, waivers made together as one entry with the days left, and
  a way on from every empty, failed or wrong page and from a refused sign-in.
- **The API**, additions only: `GET /api/v1/labels`; the failing hosts, the lowest hosts and the silent hosts in `GET /api/v1/overview`; the
  number of hosts and images in `GET /api/v1/profiles`.

Fixes: `vmsctl server verify` compares every column taken from a result with the stored document, each host with its last result,
reports a scan without a host, and goes on past a broken row; the GitHub Action warns when `summary` is neither `true` nor
`false`, and nothing an input or a program prints can be a workflow command in its log; and a line break in a path no
longer starts a line of an error message.

## v1.3.1

Fixes, most of them checks that passed on hosts that were not secure. A scan with v1.3.1 can fail, or report an error for, a control that
passed with v1.3.0 on the same host.

- **SSH**: the server is judged with the options it is started with (units, drop-ins, init scripts, inetd), and not only with `sshd_config`.
  Several servers whose settings differ are an error.
- **ICMP redirects**: each interface counts, and not only `all` and `default`.
- **Automatic security updates**: turned on but installing nothing (a masked service, everything excluded, no security archive) fails.
  Another distribution with apt than Debian and Ubuntu is an error, since its security archive is not known.
- **NFS exports** are read as `exportfs` reads them: default options, comments, quotes and escapes; a client that limits no host fails.
- **Policy packs**: a macro goes over a map in the order of its keys, so a rule gives the same verdict every time.
- **When something goes wrong**: a panic makes one check an error instead of ending the scan, and its text, which could quote a file, is not
  shown; a stored document over the limit is refused instead of cut off; an interrupted server command ends with 130.

## v1.4.0

Again mostly checks that passed on hosts that were not secure, found by comparing vmsctl with the real programs. A scan with v1.4.0 can fail,
or report an error for, a control that passed with v1.3.1 on the same host; the release notes list which.

- **What is started** ([ADR 0008](adr/0008-package-service-socket-facts.md)): OpenRC, `inittab`, init scripts beside units, and servers that a
  unit runs through a shell are read, and a service that listens on its port is not taken as off. What a removed package leaves behind no
  longer counts.
- **SSH**: a server that is not OpenSSH asks for a review, one that has not started yet is judged, and `sshd_config` is split into words as
  sshd does.
- **SNMP, vsftpd, BIND and Postfix** are judged with the files and options they are started with, or the files that their settings name.
- **Accounts and sessions**: lockout, `su` and umask settings that other settings switch off, password dates that are empty or in the future,
  and password fields in `/etc/passwd`. Shell code in startup files that is not understood is an error for the timeout and umask checks.
- **Audit rules** of the Ubuntu STIG count when the host loads them at boot, on both architectures, and something records the events.
- **Firewall, access control and network**: a firewall that accepts everything or does not start at boot fails, and `rp_filter`,
  `log_martians` and source routes are judged by what each interface does.
- **Images** of any size are scanned, with less memory, and policy packs can read the packages of Alpine.

## v1.4.1

More checks that passed on hosts that were not secure, from the same comparison with the real programs. The release notes list the verdicts
that can change.

- **Startup files**: PATH, the session timeout and umask are judged by what the login shell has after it has read all of them, and not line by
  line.
- **What is started**: servers behind tcpd, a shell or a script in inetd and xinetd, and those that an init script of another name starts
  through a variable. xinetd ignores `disable = yes # closed`, so that service counts as started.
- **Samba, BIND and vsftpd**: shares that `smb.conf` does not show, included files with a pattern, address lists as named splits them, and
  lists of users with blanks or Windows line ends.
- **Audit rules** of the Ubuntu STIG are judged by what auditctl loads: it stops at the first rule that it refuses.

## v1.4.2

Again verdicts that were wrong, in both directions. The release notes list the ones that can change.

- **Servers with kdump**: on a stock Enterprise Linux 9 or 10, every check of the started services was `ERROR`, because the script of
  `kdump.service` was too long to follow.
- **PAM**: the lines and options are read as libpam and its modules read them, and vsftpd's file with the same reader. A password check fails
  when another module asks again for the password that it refused.
- **Startup files** count only for the users who can read them, and only up to where bash stops reading.
- **inetd and xinetd** files are read as those programs read them.
- **Units and cron**: every unit directory of systemd, the drop-in directories themselves, and anacrontab. A link that a removed package left is
  no longer an `ERROR`.
- **SSH**: the default sshd of Debian and Ubuntu no longer fails for umac-64.

## v1.5.0

A profile of the STIG for RHEL 9, and more verdicts that were wrong. The release notes list the ones that can change.

- **`stig-rhel9`**: 164 of the 445 controls of the DISA STIG for RHEL 9 (V2R10), for Rocky Linux 9 and AlmaLinux 9 too. Six general checks take
  their setting from the profile.
- **`stig-ubuntu2204`** follows V2R10, and asks for the line in the file where the STIG does.
- **Home directories**: who can write them is judged by the members of the group and the ACL. **Container storage** is left out wherever the
  engine keeps it.
- **PAM**: what the modules really give, and the lockout beside smart cards, Kerberos tickets and fingerprints.
- **Services**: a firewalld that is stopped fails; each service of Postfix is judged with its own options; more time services are known.
- **SSH** lists that change the defaults, `/etc/selinux/config` as libselinux reads it, and audit rules that keep events out of the log.

## v1.6.0

More of the STIG for RHEL 9, policy packs that can use the parameterized checks, and more verdicts that were wrong.

- **`stig-rhel9`** has 233 of the 445 controls: mount options, separate file systems, and the owner, group and mode of single files are new.
- **Policy packs**: a profile of a pack can give the values to the checks that take their setting from the profile, for example a kernel
  parameter or an SSH setting.
- **Services**: what is stopped now does not count (time, automatic updates, auditd), a log server on TCP 514 is not rsh, and the ports of containers
  are left to a person. Postfix with other instances or with an open relay by a transport does not pass.
- **Accounts**: hosts with NIS lines are judged, and the evidence says when a directory such as SSSD was not looked at.
- **Mounted roots** (`--root`): the kernel parameters that ufw sets, and those that the kernel sets back.
- **AppArmor** needs a profile that is enforced. **Audit rules** count in their order.
- The values that decided a check come first in the terminal, CSV and Markdown.

## v1.7.0

Most of the audit, boot loader and sudo controls of the STIG for RHEL 9, and a server that keeps the profiles of a host apart.

- **`stig-rhel9`** has 296 of the 445 controls: the audit rules for system calls, `auditd.conf`, the audit log, boot arguments, kernel modules, core
  dumps, limits and sudo are new.
- **Server**: the latest result is that of a host and a profile, so a scan with one profile no longer hides the others
  ([ADR 0028](adr/0028-the-latest-result-of-each-profile.md)).
- **SSH on mounted roots and in images**: a setting that no file has is the default of the distribution's own server, and an image whose command gives
  sshd other options does not pass.
- **Services**: the other instances of Postfix are judged, and a link to a unit that exists nowhere does not count.
- An attestation of the log files lasts over log rotations.

## v1.8.0

Three quarters of the STIG for RHEL 9, and gaps closed in the checks of homes, SSH, PAM and images.

- **`stig-rhel9`** has 340 of the 445 controls: the directories of commands and libraries, cron, FIPS and the crypto policy, and the GNOME desktop
  with its login screen are new.
- **Server**: the results of one profile of a host can be deleted (`vmsctl server host delete --profile`), and two signed scans made at the same time
  are both accepted.
- **Homes**: a home that others can replace as a whole fails, and one that could not be looked at is an error, not a missing home.
- **Container storage** that others than root can enter is looked at for setuid files and the other checks of files.
- **SSH, PAM and images**: `Match` blocks that are for everyone, rare results of PAM modules, and permissions that the command of an image changes.

## v1.9.0

The checks of the shell startup files follow more of what real servers have.

- **`PATH`** with SDKMAN 5.21 and newer is followed, where the result was an error.
- **Shell timeout**: more valid startup files pass, and what an error in a file does to the lines after it is judged as the shell does.
- **`su`**: a group that a directory such as LDAP can add members to does not pass by its members in `/etc/group` alone.

## v1.10.0

More of the STIG for RHEL 9: where logs go, packages, the network, mail and the files of SSH.

- **`stig-rhel9`** has 369 of the 445 controls. What rsyslog logs and how it forwards is followed through its whole configuration, in both notations, as rsyslogd does.
- **New**: the signature checks of dnf and its repositories, the time servers and ports of chrony, name servers and NetworkManager, the backend of firewalld, who may connect to Postfix, the mail for postmaster, the default target,
  rngd, `shosts` files, the owner of sshd's configuration and the mode of its host keys, and the password for emergency and single-user mode.

## v1.11.0

More of the STIG for RHEL 9: accounts and home directories, umasks and idle sessions, SELinux, su, and the PAM files.

- **`stig-rhel9`** has 400 of the 445 controls. The lines of system-auth and password-auth are run as PAM does, so a line that is there and does nothing fails.
- **New**: the age and the hash of existing passwords, primary groups, the group and mode of homes and dot files, the umask and PATH in the startup files of users, the umask of the system, `StopIdleSessionSec`, a record of failed logins
  that outlives a restart, the SELinux policy, pam_wheel for su, and the hashes of libuser.
- **Fixed**: a link of a user that only reads like one to /dev/null does not pass the checks of .rhosts and startup files any more.

## v1.12.0

A new look of the dashboard: it begins with its conclusion and leads to the next thing to fix.

- **The overview, a host and a control** begin with a sentence: the pass rate and what it is with the first three controls fixed, or on how many hosts a control fails. *Start fixing* opens the fix order.
- **One line per item** in every list, one panel beside the menu instead of boxes in boxes, one accent colour besides those of the statuses, and discs as status signs.
- **The waivers that need a decision** are over those in force: ended while the host still fails the control, or made for an older version of the profile.
- **Fixed**: the project page is no longer wider than a phone.

## v1.13.0

Fewer false passes, and lists, a calendar and a matrix of the dashboard's own.

- **The matrix has square cells**, and the status bar is one continuous bar in the same colours: only what fails or is an error has a strong one.
- **Our own lists, calendar and checkboxes** in place of the browser's, by the keyboard too; the last day of a waiver can be typed or chosen.
- **PAM and login.defs as the installed libpam reads them**: unusual stacks, and `/etc/login.defs.d` where that libpam reads it (Enterprise Linux 9, Amazon Linux 2023).
- **What the boot menu of a mounted root starts**: `lsm=`, `security=`, `apparmor=` and the configuration of the kernel, for SELinux and AppArmor, with the menus of GRUB, systemd-boot, extlinux and the Raspberry Pi.
- **stig-rhel9 with environment-modules**: the umask controls are decided, no longer an error, when the package is as it was installed.
- **Fixed**: a half-written waiver outlives a change of the window's width, and the bars and the matrix show in forced colours.

## v1.14.0

AIDE, SSSD and smart cards in the RHEL 9 STIG, and pages that can be printed.

- **stig-rhel9 has 410 of the 445 controls** (revision 7): AIDE runs every week, mails its result and compares what the STIG wants, as the installed version reads aide.conf; SSSD takes smart cards, asks whether a certificate is still good, and keeps cached logins for a day at most.
- **On paper**: the whole matrix in blocks of columns, the colours of the statuses in the dashboard and the HTML report, and pages without the menu.
- **No message of a command repeats what a configuration file has**: a failed `sshd -T` is told by the file, the line and a reason in words of vmsctl.
- **Forced colours** show what is chosen, and a cell of the matrix without a result is an outline.

## Next

Candidates for a later 1.x:

- More of the STIG for RHEL 9 (`stig-rhel9`, [docs/stig.md](stig.md#rhel-9), has 410 of its 445 controls): files that
  differ from their package are not checked yet.
- PostgreSQL as an option.
- Roles beyond viewer, operator and admin, and OIDC inside vmsctl: not now ([ADR 0015](adr/0015-dashboard-sign-in.md); an
  authenticating proxy works today).

## Later

- CIS mapping overlays (control IDs only); packs in the agents, packs as a signed bundle or from a registry.
- More distros (SUSE); scanning an image straight from a registry, zstd layers.
- Notifications beyond the webhook.
