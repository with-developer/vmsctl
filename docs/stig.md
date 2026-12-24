# The DISA STIG profile (Ubuntu 22.04)

`stig-ubuntu2204` checks a host against the controls of the
[Canonical Ubuntu 22.04 LTS Security Technical Implementation Guide](https://public.cyber.mil/stigs/) (STIG), version V2R8, that
the US Department of Defense publishes through DISA. It is vmsctl's profile for a US baseline.

```sh
sudo vmsctl scan --profile stig-ubuntu2204
vmsctl explain UBTU-22-255040          # what a control looks at, why, how to fix it
```

## What it covers, and what it does not

**This is not a complete STIG assessment.** The profile has the 76 controls (of the 188 of V2R8) that vmsctl can decide, and says
nothing about the other 112: the audit rules for system calls, the ownership and mode of system commands and libraries, smart cards and PKI, FIPS, the
boot loader password, the graphical session, `sudo` policy details and the lockout and other PAM settings are not checked yet. A scan that passes
the profile means those 76 controls pass; it does not mean the host meets the STIG. Use the STIG's own SCAP content or checklist for an
assessment, and this profile for what it checks, with the evidence behind each result.

| Area | Controls |
|---|---|
| Boot and kernel | `UBTU-22-211015` (Ctrl-Alt-Delete masked), `UBTU-22-213010` (kernel log), `UBTU-22-213020` (ASLR), `UBTU-22-253010` (SYN cookies) |
| Packages | installed: `215010` (libpam-pwquality), `215015` (chrony), `251010` (ufw), `255010` (openssh-server), `431010` (apparmor), `653010` (auditd); not installed: `215020` (systemd-timesyncd), `215025` (ntp), `215030` (rsh-server), `215035` (telnetd, telnetd-ssl, inetutils-telnetd), `215040` (nfs-kernel-server) |
| Firewall | `251015` (ufw turned on), `251020` (the ufw service starts at boot) |
| SSH | `255015` (the service starts at boot), `255025` (no empty passwords, no user environment), `255030`, `255035` (a dead connection is closed: after one unanswered check, within 10 minutes), `255040` (no X11 forwarding) |
| Audit rules | the commands: `654010`, `654015`, `654020`, `654025`, `654030`, `654035`, `654040` (apparmor_parser, chacl, chage, chcon, chfn, chsh, crontab), `654050`, `654065`, `654070`, `654075`, `654080`, `654085`, `654090`, `654095`, `654100`, `654105`, `654110`, `654115`, `654120`, `654125` (gpasswd, mount, newgrp, pam_timestamp_check, passwd, setfacl, ssh-agent, ssh-keysign, su, sudo, sudoedit, umount, unix_update, usermod); the programs watched with `-w`: `654045` (fdisk), `654055` (kmod), `654060` (modprobe); the files: `654130`, `654135`, `654140`, `654145`, `654150` (group, gshadow, opasswd, passwd, shadow), `654190`, `654195`, `654200`, `654205`, `654210`, `654215` (the journal, btmp, wtmp, utmp, faillog, lastlog), `654220`, `654225` (sudoers, sudoers.d), `654235` (sudo.log) |
| Accounts and passwords | `411010` (root locked), `411015` (unique UIDs), `411025` (minimum age 1 day), `411030` (maximum age 60 days), `412030` (idle shell timeout 15 minutes), `412035` (`UMASK 077`), `611010`, `611015`, `611020`, `611025` (an upper-case letter, a lower-case letter, a digit, a special character), `611030` (dictionary check), `611035` (15 characters), `611040` (8 characters changed), `611055` (pam_unix: SHA-512, 100,000 rounds), `611065` (no empty passwords, in /etc/shadow or /etc/passwd), `611070` (login.defs: SHA-512) |

(Control IDs are `UBTU-22-` followed by the number.)

## How a control is mapped

A check is mapped to a control only when it decides exactly what the STIG requires, with the STIG's own number as a parameter where it
fixes one (60 days, 15 characters, 900 seconds). A looser check would let a host pass a control that it fails, which vmsctl does not do:
for example the STIG asks for `ENCRYPT_METHOD SHA512`, and `accounts.password-hash-method` also accepts SHA-256 and yescrypt, so
`UBTU-22-611070` does not use it. Where a control needs a package, a unit, a setting or a number, a small generic check takes it as a
parameter (`packages.installed`, `packages.absent`, `services.unit-enabled`, `services.unit-masked`, `accounts.pwquality-setting`,
`accounts.login-defs-setting`, `accounts.pam-unix-hash`), and the profile says which.

The control IDs and their importance (CAT I is `high`, CAT II `medium`, CAT III `low`) are the STIG's; the STIG is a US government work.
The titles are vmsctl's own short wording. The mapping was made against the control list that
[ComplianceAsCode](https://github.com/ComplianceAsCode/content) publishes for this STIG and checked against each control's check text in V2R8.
The profile names the system it is for (`os: [ubuntu-22.04]`): on any other host every control is `NOT_APPLICABLE`, with the reason, because a
standard written for Ubuntu 22.04 says nothing true about another system.

Two controls are about /etc/login.defs only, as the STIG's own check is, and their titles say so. `UBTU-22-412035` (`UMASK 077`) does
not decide the umask of a user whose primary group is their own: with `USERGROUPS_ENAB yes`, the default on Ubuntu, login and pam_umask give
that group the owner's bits (077 becomes 007). `UBTU-22-611070` (`ENCRYPT_METHOD SHA512`) is about useradd, chpasswd and the other
shadow-utils tools, not `passwd`, which hashes with the option on pam_unix's line (yescrypt on a stock Ubuntu 22.04): that is
`UBTU-22-611055`, so a stock host passes 611070 and fails 611055.

Some mappings are stricter than the STIG, never looser. `UBTU-22-255030` (`ClientAliveCountMax 1`) and `UBTU-22-255035`
(`ClientAliveInterval` 600 or less) both use `ssh.client-alive`, which asks for both settings, because only both together close a dead
connection: a host that sets only one of them fails both controls. The password quality controls (`611010` to `611040`) read the value
libpwquality uses (an argument on the PAM line counts, as the STIG's `grep` of pwquality.conf does not), and also fail when pam_pwquality is
not in the password stack or only warns. `UBTU-22-611035` uses `accounts.password-min-length`, which subtracts positive
`dcredit` and `ucredit` credits from `minlen`, so a host that sets `minlen = 15` together with a positive credit can fail where the STIG would
pass it; and `accounts.password-max-age` also fails a value of 0 or less. `UBTU-22-611065` also fails for an empty password field in
/etc/passwd, with which `su` asks for no password whatever /etc/shadow has (the STIG looks at /etc/shadow only). `UBTU-22-611055` reads the pam_unix line that the passwd stack
actually runs, in /etc/pam.d/common-password: `sha512` must be its last hashing option (a later `yescrypt` on the same line wins in pam_unix,
though the STIG's `grep` would still see `sha512`), and `rounds=` must be on it, 100000 or more: like the STIG's check, it reads the line, so
rounds that pam_unix would take from `SHA_CRYPT_MAX_ROUNDS` in login.defs do not count. Two pam_unix lines in the stack that both run with
different options make the result `ERROR`. The audit rules are read from the files that the host loads at boot, not from the running kernel: a rule added with `auditctl` since boot is
not seen, and a line that vmsctl cannot read makes the result `ERROR`, never a pass; so does one with a name that `auditctl` may not know and stop at, such as a system call that the machine does not have (`-S chown` with `arch=b64` on arm64). Names that came after audit 2.8, such as `openat2`, are looked for in the libaudit of the host. `-r` with a limit makes the result `ERROR` too, as the events above it are lost. The files are `/etc/audit/rules.d/*.rules`, put together
as `augenrules --load` does it when `auditd.service` starts (a `-D` in any of them comes first, and the last `-e` last); a rule that is only
in `/etc/audit/audit.rules` counts when there is no rules.d, or when the unit runs `auditctl -R` in place of augenrules. Rules after one that
`auditctl` cannot load do not count, as it stops there: a rule that is there already, or one for a path in a directory that does not exist,
unless `-i` or `-c` is before it. The evidence names that rule (`audit.stopped`). The controls fail,
whatever the rules are, when auditd is not installed or nothing starts it at boot (`auditd.service` is not enabled or masked), when `auditctl`
refuses `audit.rules` because it is not root's or everyone can write to it (audit 3.0 and older, as on Ubuntu 22.04), when the kernel runs with `audit=0`, and when a file has
`-e 0` or `-a task,never`. A unit or an init script that loads or changes the rules in another way makes the result `ERROR`, and so does an
`auditd.conf` that has `local_events = no` or `write_logs = no`, or a setting that auditd may not start with. A rule with `arch=b32` or `arch=b64` counts
only when both are there; the STIG's own rules for commands and files have no `arch`, which covers both. A command rule counts only in the form the STIG gives (`-a always,exit -F path=... -F perm=x -F auid>=1000 -F auid!=unset`); the
path must be the STIG's own (`/bin/su`, not `/usr/bin/su`). A rule narrowed by another filter (a user, an exit code, success) does not count, a
`never` rule for a path removes it, also when it has another name of the same file (`/usr/bin/su` for `/bin/su`), and a `never` rule that names no path makes the result `ERROR`; a rule on a directory counts for the directory
only. More controls come as the checks they need exist (the audit rules for system
calls are the largest group left).
