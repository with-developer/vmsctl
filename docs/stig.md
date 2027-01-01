# The DISA STIG profiles (Ubuntu 22.04 and RHEL 9)

vmsctl's profiles for a US baseline check a host against the controls of a Security Technical Implementation Guide
([STIG](https://public.cyber.mil/stigs/)), which the US Department of Defense publishes through DISA:

| Profile | STIG | Controls it checks | For |
|---|---|---|---|
| `stig-ubuntu2204` | Canonical Ubuntu 22.04 LTS, V2R10 | 76 of 191 | Ubuntu 22.04 |
| `stig-rhel9` | Red Hat Enterprise Linux 9, V2R10 | 410 of 445 | RHEL 9, Rocky Linux 9, AlmaLinux 9 |

```sh
sudo vmsctl scan --profile stig-ubuntu2204
sudo vmsctl scan --profile stig-rhel9
vmsctl explain UBTU-22-255040          # what a control looks at, why, how to fix it
```

**Neither is a complete STIG assessment.** A scan that passes a profile means that the controls in it pass; it does not mean the host meets the
STIG. The rest of this page is about Ubuntu 22.04 first, and about [RHEL 9](#rhel-9) at the end.

## What the Ubuntu 22.04 profile covers, and what it does not

The profile has the 76 controls (of the 191 of V2R10) that vmsctl can decide, and says
nothing about the other 115: the audit rules for system calls, the ownership and mode of system commands and libraries, smart cards and PKI, FIPS, the
boot loader password, the graphical session, `sudo` policy details and the lockout and other PAM settings are not checked yet. A scan that passes
the profile means those 76 controls pass; it does not mean the host meets the STIG. Use the STIG's own SCAP content or checklist for an
assessment, and this profile for what it checks, with the evidence behind each result.

| Area | Controls |
|---|---|
| Boot and kernel | `UBTU-22-211015` (Ctrl-Alt-Delete masked), `UBTU-22-213010` (kernel log), `UBTU-22-213020` (ASLR), `UBTU-22-253010` (SYN cookies) |
| Packages | installed: `215010` (libpam-pwquality), `215015` (chrony), `251010` (ufw), `255010` (openssh-server), `431010` (apparmor), `653010` (auditd); not installed: `215020` (systemd-timesyncd), `215025` (ntp), `215030` (rsh-server), `215035` (telnetd, telnetd-ssl, inetutils-telnetd), `215040` (nfs-kernel-server) |
| Firewall | `251015`, `251020` (ufw is on, its unit starts at boot, and has started since ufw was turned on) |
| SSH | `255015` (the service runs and starts at boot), `255025` (no empty passwords, no user environment), `255030`, `255035` (a dead connection is closed after one unanswered check, which comes within 10 minutes), `255040` (no X11 forwarding) |
| Audit rules | the commands: `654010`, `654015`, `654020`, `654025`, `654030`, `654035`, `654040` (apparmor_parser, chacl, chage, chcon, chfn, chsh, crontab), `654050`, `654065`, `654070`, `654075`, `654080`, `654085`, `654090`, `654095`, `654100`, `654105`, `654110`, `654115`, `654120`, `654125` (gpasswd, mount, newgrp, pam_timestamp_check, passwd, setfacl, ssh-agent, ssh-keysign, su, sudo, sudoedit, umount, unix_update, usermod); the programs watched with `-w`: `654045` (fdisk), `654055` (kmod), `654060` (modprobe); the files: `654130`, `654135`, `654140`, `654145`, `654150` (group, gshadow, opasswd, passwd, shadow), `654190`, `654195`, `654200`, `654205`, `654210`, `654215` (the journal, btmp, wtmp, utmp, faillog, lastlog), `654220`, `654225` (sudoers, sudoers.d), `654235` (sudo.log) |
| Accounts and passwords | `411010` (root locked), `411015` (unique UIDs), `411025` (minimum age 1 day), `411030` (maximum age 180 days), `412030` (idle shell timeout 15 minutes), `412035` (`UMASK 077`), `611010`, `611015`, `611020`, `611025` (an upper-case letter, a lower-case letter, a digit, a special character), `611030` (dictionary check), `611035` (15 characters), `611040` (8 characters changed), `611055` (pam_unix: SHA-512, 100,000 rounds), `611065` (no empty passwords, in /etc/shadow or /etc/passwd), `611070` (login.defs: SHA-512) |

(Control IDs are `UBTU-22-` followed by the number.)

## How a control of Ubuntu 22.04 is mapped

A check is mapped to a control only when it decides what the STIG's check text asks for, or more, with the STIG's own number as a parameter where it
fixes one (180 days, 15 characters, 900 seconds); the few exceptions are below. A looser check would let a host that is not safe pass, which vmsctl does not do:
for example the STIG asks for `ENCRYPT_METHOD SHA512`, and `accounts.password-hash-method` also accepts SHA-256 and yescrypt, so
`UBTU-22-611070` does not use it. Where a control needs a package, a unit, a setting or a number, a small generic check takes it as a
parameter (`packages.installed`, `packages.absent`, `services.unit-active`, `services.unit-masked`, `sysctl.saved-parameter`, `ssh.setting`,
`accounts.pwquality-file-setting`, `accounts.login-defs-setting`, `accounts.pam-unix-hash`), and the profile says which.

**A line in the file, not only the right behavior.** For many controls a missing, commented or conflicting line is a finding of the STIG also where the
default is right, so vmsctl fails them too, and a stock Ubuntu 22.04 fails some that it seems to meet:

- `UBTU-22-255025` to `255040`: a line of sshd_config, or of a file that it includes, has to set the keyword. A `Match` block with another value fails them, and so does a line
  with another value that the server does not use: the sshd_config of Ubuntu has `X11Forwarding yes`, so a `no` in sshd_config.d is not enough for `255040`, and
  the `yes` has to go.
- `UBTU-22-213010` and `UBTU-22-253010`: the kernel has the value, and a file of sysctl.d or /etc/sysctl.conf sets it. Every line that names the parameter has to
  agree, also in a file that another one hides, and one of them has to be applied at boot. For `213020` (ASLR) the line may be missing.
- `UBTU-22-611010` to `611040`: the setting is in /etc/security/pwquality.conf. A file of pwquality.conf.d and an option on the PAM line, both of which
  libpwquality reads, do not count.
- `UBTU-22-412030`: the `TMOUT` that login shells get is set in /etc/bash.bashrc or a file of /etc/profile.d that every user can read. With `UMASK 077` in force, a file that the
  STIG's `echo TMOUT=900 >> ...` creates has mode 0600 and does nothing for ordinary users, so it fails: `chmod 644` it.

**Where the STIG's text finds more.** In two cases its commands also report lines that do not make the host less safe than the control asks, and vmsctl passes them (`411030`, below, is a third difference):

- `UBTU-22-213010` and `UBTU-22-213020`: the STIG's `grep` reads every file under /etc/sysctl.d (`99-local.conf.bak`, `x.conf.dpkg-old`, `zz.txt`, subdirectories). vmsctl reads
  the `*.conf` files, the only ones that are applied.
- `UBTU-22-255025` to `255040`: another value in a `Match` block fails only when it is outside what the control allows (600 for all and 300 in a `Match` are conflicting
  results to the STIG), and a line of a `Match` block that an earlier line of the same block overrides is not counted.

**ufw.** The STIG asks for `Status: active` from `ufw status`, for `251015` and `251020` alike. vmsctl does not run it and does not read the rules of the kernel: both controls fail when
ufw is off, not installed or not started at boot, and pass when its unit is active as well and was started after the last change of /etc/ufw/ufw.conf. Otherwise they are
`MANUAL`: `systemctl stop ufw` took the rules away, or the file was edited by hand and nothing has loaded them yet, or `ufw enable` or `ufw reload`, which write the
file, loaded them without starting the unit. `ufw status` tells which, and `systemctl restart ufw` or a reboot settles it. That another program has removed
the rules of a running ufw is not seen.

The control IDs and their importance (CAT I is `high`, CAT II `medium`, CAT III `low`) are the STIG's; the STIG is a US government work.
The titles are vmsctl's own short wording. The mapping was made against the control list that
[ComplianceAsCode](https://github.com/ComplianceAsCode/content) publishes for this STIG and checked against each control's check text in V2R10 (30 September 2026).
The profile names the system it is for (`os: [ubuntu-22.04]`): on any other host every control is `NOT_APPLICABLE`, with the reason, because a
standard written for Ubuntu 22.04 says nothing true about another system.

Two controls are about /etc/login.defs only, as the STIG's own check is, and their titles say so. `UBTU-22-412035` (`UMASK 077`) does
not decide the umask of a user whose primary group is their own: with `USERGROUPS_ENAB yes`, the default on Ubuntu, login and pam_umask give
that group the owner's bits (077 becomes 007). `UBTU-22-611070` (`ENCRYPT_METHOD SHA512`) is about useradd, chpasswd and the other
shadow-utils tools, not `passwd`, which hashes with the option on pam_unix's line (yescrypt on a stock Ubuntu 22.04): that is
`UBTU-22-611055`, so a stock host passes 611070 and fails 611055.

`UBTU-22-411030` was 60 days up to V2R8 and is 180 days in V2R10. Its check text calls a value *below* 180 a finding, which contradicts its title, a maximum of 180 days, and
DISA's own SCAP content, which accepts 1 to 180. vmsctl does as the SCAP content does.

Some mappings are stricter than the STIG. `UBTU-22-255035` fails for `ClientAliveInterval 0`, with which the server never asks. (Only `255030` and `255035` together close a
dead connection; each is judged by its own line, as in the STIG.) The SSH controls are `MANUAL` when the host starts another SSH server. The exceptions that the STIG allows are not known to vmsctl: another firewall in use
(`251010`, `251020`), an approved NFS server (`215040`), documented X11 forwarding (`255040`). Use a [waiver](configuration.md#waivers) for those. The password quality controls (`611010` to `611040`) also fail when pam_pwquality is
not in the password stack or only warns, and when an option on its PAM line replaces the setting of the file. `UBTU-22-611035` also uses `accounts.password-min-length`, which subtracts positive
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
whatever the rules are, when auditd is not installed or nothing starts it at boot (`auditd.service` is not enabled or masked), when `auditd.service` does not run now although it starts at boot (it was stopped or it failed; `auditctl -l`
can still list the rules then, but what they record does not get to the audit log), when `auditctl`
refuses `audit.rules` because it is not root's or everyone can write to it (audit 3.0 and older, as on Ubuntu 22.04), when the kernel runs with `audit=0`, and when a file has
`-e 0` or `-a task,never`. A unit or an init script that loads or changes the rules in another way makes the result `ERROR`, and so does, on a mounted root, a unit that takes the rights for it away (`User=`, `CapabilityBoundingSet=`), and an
`auditd.conf` that has `local_events = no` or `write_logs = no`, or a setting that auditd may not start with. An action `exec` counts when auditd is known to start with its program: a regular
file of root's in `/usr/local/bin`, `/usr/local/sbin`, `/usr/local/libexec` or `/etc/audit` and no link, with the mode 0755, 0750 or (from audit 3.0 on) 0555, that does not name `auditctl` or `augenrules`. With a policy of
SELinux in `/etc/selinux` it needs a label that belongs there too (`restorecon` sets it; a file moved from `/root` keeps its old one). A rule with `arch=b32` or `arch=b64` counts
only when both are there; the STIG's own rules for commands and files have no `arch`, which covers both. A command rule counts only in the form the STIG gives (`-a always,exit -F path=... -F perm=x -F auid>=1000 -F auid!=unset`); the
path must be the STIG's own (`/bin/su`, not `/usr/bin/su`). A rule narrowed by another filter (a user, an exit code, success) does not count, a
`never` rule for a path removes it, also when it has another name of the same file (`/usr/bin/su` for `/bin/su`), and a rule on a directory counts for the directory
only. A `never` rule that names no path, as many rule sets have for chrony or VMware Tools, makes the result `ERROR` only for the paths whose
events it can keep out: the kernel takes the first rule that matches, so it does nothing to the rules before it, nor to rules for another
architecture or for other users (`auid=unset` beside the STIG's command rules), and one that is about files only (`perm=wa`, or `arch=` with other system
calls than `execve`) does nothing to the rules for commands. One for system calls that set the clock or use the network
(with `arch=`), or for a program that the host does not have and that only root can put there, makes no difference either. A `never` rule for a
directory is judged the same way for the paths that are not in it, as an event can be about two files (a script in the directory that names the
program of a rule in its first line), so put it after the rules that a control asks for. An `exclude` rule for a user or a program is judged
the same way, wherever it is, when `-i` is before it; without `-i` the result is `ERROR`, as `auditctl` stops at such a rule with an older kernel.
Without `-i` it also stops at any rule with an SELinux filter (`subj_type=` and the like) when the kernel has SELinux and no policy, as Enterprise Linux 9 with
`SELINUX=disabled`: the result is `ERROR` unless the policy is there or the running kernel has no SELinux. More controls come as the checks they need exist (the audit rules for system
calls are the largest group left).

The profile was checked on Ubuntu 22.04.5 with systemd running, as installed and after the STIG's fixes with a restart of ufw, against the STIG's own check commands for all of its 76 controls (the
audit rules against the rule files, as `auditctl -l` needs the audit system of the machine), and with one setting at a time taken back.

## RHEL 9

`stig-rhel9` has the 410 controls (of the 445 of V2R10) that vmsctl can decide with what it reads today, and says nothing about the other 35: files that differ from their package or have
no owner and the password of the boot loader are among those that are not checked yet. The control IDs, their importance and the check texts are those of the STIG that DISA published on 30 September 2026, compared with the
control list that [ComplianceAsCode](https://github.com/ComplianceAsCode/content) has for it; the titles are vmsctl's own.

| Area | Controls |
|---|---|
| Packages | installed: `215010`, `215075`, `215080`, `215085`, `215090`, `215095`, `215100`, `215101`, `251010`, `252010`, `255010`, `255020`, `431025`, `431030`, `432010`, `433010`, `611175`, `611185`, `651010`, `652010`, `652015`, `653010`, `653130` (such as firewalld, chrony, fapolicyd, aide, rsyslog, audit); not installed: `215015`, `215020`, `215025`, `215040`, `215045`, `215050`, `215055`, `215060`, `215070` (vsftpd, sendmail, nfs-utils, telnet-server, gssproxy, iprutils, tuned, tftp-server, the X server); dnf: `214015`, `214020`, `214025`, `214035` (it checks signatures, of files and in every repository too, and removes what nothing needs) |
| Services | running and started at boot: `211040`, `251015`, `252015`, `255015`, `433015`, `611180`, `652020`, `653015` (the journal, firewalld, chronyd, sshd, fapolicyd, pcscd, rsyslog, auditd); masked: `211050`, `211055`, `213100`, `213115` (Ctrl-Alt-Delete, the debug shell, core dumps of systemd, kdump); not started: `231040` (autofs); also `211030` (the host boots to the command line), `211035` (rngd) |
| Network and mail | `251030` (firewalld uses nftables), `252035`, `252040` (two name servers, the DNS mode of NetworkManager), `252050`, `252060` (who may connect to Postfix, the mail for postmaster) |
| Time, logs and recovery | `252025`, `252030` (chronyd answers no time clients and takes no commands over the network), `252020` (it asks a time server every day), `652025` (rsyslog takes no messages from other hosts), `652030`, `652060` (rsyslog logs auth, authpriv, daemon and cron), `652055`, `652050`, `652045`, `652040` (audit records go to another host: over TCP, with the driver gtls, encrypted, to a server whose name is checked), `611195`, `611200` (emergency and single-user mode ask for the password of root) |
| Boot arguments of the kernel | `212035` to `212055` (vsyscall, page_poison, init_on_free, pti, audit), `653120` (audit_backlog_limit), `212015` (no systemd.confirm_spawn), `213110` (no noexec, and processors with NX) |
| Kernel modules that cannot be loaded | `213045` to `213065` (atm, can, firewire-core, sctp, tipc), `231195` (cramfs), `291010` (usb-storage), `291035` (bluetooth) |
| Kernel parameters | `213010` to `213040`, `213070`, `213075`, `213080`, `213105`, `251045`, `253010` to `253075`, `254010` to `254040` |
| Core dumps, limits, Ctrl-Alt-Delete | `213085`, `213090` (coredump.conf), `213095`, `412040` (core and maxlogins in limits.conf), `211045` (pressing it seven times) |
| sudo | `432015` to `432030`, `611085`, `611145` |
| SSH | `255030` to `255050`, `255080` to `255100`, `255135` to `255165`, `255175` |
| FIPS and the crypto policy | `671010` (the kernel), `215105`, `672020` (the policy and its files), `255064` to `255075` (the ciphers and MACs for SSH), `671020`, `672050`, `672055` (Libreswan, BIND and OpenSSL take it) |
| The desktop | the login screen: `271010` to `271015`, `271040`, `271095`, `271100`, `271115`; the session: `271020` to `271035` (removable media), `271045` to `271085` (the screen lock and when it comes), `271105`, `271110` (Ctrl-Alt-Delete); `271090` (the dconf databases are up to date) |
| Files | owner, group and mode: `232055` to `232100`, `232105` to `232165`, `232270` (/etc/passwd, /etc/shadow, /etc/group, /etc/gshadow and their backups), `212025`, `212030` (grub.cfg), `232025`, `232030`, `232170` to `232185` (/var/log and /var/log/messages), `232103`, `232104` (/etc/audit), `232035`, `232220`, `232225` (the audit tools and rsyslogd), `232010` to `232020`, `232190` to `232215` (commands, libraries and their directories), `232230`, `232235` (/etc/cron*), `255105`, `255110` (the configuration of the SSH server), `255120`, `255125` (its host keys); not there: `252070`, `252075` (shosts.equiv and .shosts); in home directories: `232045`, `232050` (the modes of the files whose name starts with a dot, and of the directories); `431010`, `431015` (SELinux enforcing, with the policy targeted) |
| File integrity (AIDE) | `651015` (cron runs it every week and mails the result), `651020`, `651030`, `651035` (SHA-512, access control lists and extended attributes on every line), `651025` (the audit tools); `651010` (it is installed) is above |
| File systems | of their own: `231010` to `231035` (/home, /tmp, /var, /var/log, the directory of the audit log, /var/tmp); mounted with nodev, nosuid or noexec: `231045` to `231055` (/home), `231095`, `231100` (/boot), `231105` (/boot/efi), `231110` to `231120` (/dev/shm), `231125` to `231135` (/tmp), `231140` (/var), `231145` to `231155` (/var/log), `231160` to `231170` (/var/log/audit), `231175` to `231185` (/var/tmp), `231065` to `231075` (NFS), `231080` to `231090` (removable media), `231200` (every local disk but the one of /) |
| Accounts and passwords | `411010`, `411020`, `411030`, `411035`, `411065`, `411100`, `412050`, `412065`, `611075`, `611140`, `611155`; the sessions: `412035` (`TMOUT`), `412055`, `412060`, `412070` (the umask in /etc/bashrc, /etc/csh.cshrc and /etc/profile), `412080` (systemd-logind ends idle ones); `432035` (only the group wheel can use su), `611135` (the hashes of libuser); the accounts there are: `411015`, `611080`, `671015` (the maximum and minimum age of their passwords, SHA-512), `411045`, `411110` (their groups), `411060`, `411070` (their home directories), `411025`, `411055` (the umask and PATH in their startup files); `411050` (a new account is turned off when its password has expired); the lock after failed logins: `411075` to `411090`, `411105` (the record of them is still there after a restart), `412045`, `431020` (its SELinux type); the rules for new passwords: `611060` to `611070`, `611090` to `611130`; the PAM files system-auth and password-auth: `611010` (how often a new password is asked for), `611025` (no `nullok`), `611030`, `611035` (pam_faillock), `611040`, `611045` (pam_pwquality), `611050`, `611055` (100,000 rounds), `671025` (SHA-512) |
| Smart cards and SSSD | `611160` (OpenSC uses the driver of the Common Access Card), `611165` (SSSD takes a card at a login), `611170` (and checks its certificate with the issuer), `631015` (a rule says which account a card is for), `631020` (logins without the directory work for a day); the packages and pcscd are above |
| Audit rules | the commands: `654030` to `654060`, `654085` to `654095`, `654100` to `654200`; the files: `654215` to `654255`; the system calls: `654010` (programs that become root), `654015` to `654025`, `654065` to `654080`, `654205`, `654210`; what cron runs: `654097`; how the audit system runs: `654265` to `654275` (`-f 2`, `--loginuid-immutable`, `-e 2`) |
| Audit daemon | auditd.conf: `653020`, `653025`, `653035` to `653075`, `653095` to `653105` (what happens when the disk fills up or fails, who gets the mail, the format, the flushing); who can read the audit log and the configuration: `653080` to `653090`, `653110` |

(Control IDs are `RHEL-09-` followed by the number. The [page of the profile](https://with-developer.github.io/vmsctl/stig/rhel9/) has them all, with
what each looks at.)

**The rebuilds.** DISA wrote the STIG for RHEL 9 only. The profile also applies to Rocky Linux 9 and AlmaLinux 9, whose packages, paths, defaults and
units are those of RHEL, so the same settings are read in the same way; the packages that the controls name exist in all of them. For a rebuild the
result says how the host is configured, not that a STIG for it is met: there is none. `215010` (subscription-manager) means little on a host
without a subscription; record a [waiver](configuration.md#waivers) for it. On any other host every control is `NOT_APPLICABLE`.

**The same principle.** A check is mapped only when it decides what the STIG's check text asks for, or more; the few differences are below. Many controls of this STIG ask
that a setting is written in a file, and call a missing or commented line a finding also where the default is right. So `ssh.setting`,
`accounts.lockout-setting` and `accounts.pwquality-file-setting` count no default. Controls whose nearest check is looser are left out, for example
`232250` and `232255` (files without an owner or group: vmsctl does not look into
the storage of container engines, such as /var/lib/containers). Of the audit controls two are left out: `653030` (space for a week of records: how much a week needs, a scan cannot tell)
and `653125` (the address that root's mail goes to, in Postfix's alias maps). Of those about the boot loader, `212010` (its password: the file with the hash is one that vmsctl never reads)
and `212020` (whether the name of its superuser is one that is hard to guess) are left out, and so is `431016` (which groups are the ones that need a role for sudo, only you know). `631010` (the root CA of the US Department of Defense for smart cards) is not checked yet.

**File systems: now and after the next boot.** For the directories the STIG asks what is mounted now (`mount`), and for NFS and removable media what /etc/fstab says. vmsctl
looks at both, as `mount -o remount,nodev /home` is gone after a reboot and an edited line counts only from then on:

| Mounted now | /etc/fstab, or a mount unit | A running host | A mounted root (`--root`) |
|---|---|---|---|
| with the option | has it | `PASS` | `PASS` |
| with the option | has the directory without it | `FAIL`: gone at the next boot | `FAIL` |
| with the option | says nothing about the directory | `PASS`, as the STIG asks (something else mounted it) | `FAIL`: nothing mounts it |
| without the option | has it | `FAIL`: not remounted | `PASS` |
| nothing | whatever it says | `FAIL` | what it says |
| an automount that nobody has used yet | whatever it says | what it says, `ERROR` when it says nothing | what it says |

- **Nothing mounted** at a directory fails its option controls too, also when the file system that the directory is on has the option: the STIG says so for /home, and its commands
  print nothing for the others. `231105` does not apply on a host without /boot/efi (BIOS) or where it is vfat, as the STIG says.
- **The configuration** is /etc/fstab and the mount units that are enabled, with systemd's order: a unit in /etc comes before the line for the same directory, the line before a unit
  of a package (tmp.mount), `Options=` of a drop-in replaces the options, and a masked unit mounts nothing, whatever the line says. In a mounted root a line with
  `noauto` does not count, as a boot does not mount it, unless it is an automount. Without a line for it, systemd mounts /dev/shm with nodev and nosuid, but not noexec.
- **Options** are read as `mount` reads them: the last of `nodev` and `dev` counts, `defaults` changes nothing, and `user`, `users`, `owner` and `group` imply some of them.
- **Of several mounts on one directory** the one on top counts for a directory, and one below another mount does not; the controls about all NFS shares and disks (`231065` to `231075`, `231200`) look at every one. Symbolic links are followed (/home that leads to /var/home). vmsctl reads the mount
  table of the first process, as it may have a /tmp of its own in a systemd unit.
- **A bind mount** whose line does not have the option has what the mount that it shows has at boot. Where the line has other options as well (`ro`, `noatime`, `nosuid`), Enterprise Linux 9
  loses those of the source and newer versions of `mount` keep them, so the result is an `ERROR`, as it is for anything that cannot be read or told: a mount unit wanted only by a target that
  a boot may not start, or a Btrfs subvolume whose disk has two names.

**The arguments of the kernel: now and at the next boot.** The STIG asks `grubby --info=ALL`, and /etc/default/grub for some. vmsctl reads the files behind them and fails a control when any place says otherwise:

- the running kernel (/proc/cmdline). After `grubby --update-kernel=ALL --args=...` the control passes only once the host has been rebooted. In a mounted root only the other places count;
- every entry of the boot menu in /boot/loader/entries, the rescue entry included, with `$kernelopts` filled in from grubenv or grub.cfg, and the entries written in grub.cfg and custom.cfg, but not those of other systems that os-prober found. The entries of systemd-boot are read as they are, and of those of Xen the line of the kernel of Linux;
- /etc/kernel/cmdline, from which the entry of the next kernel is made, when there is one;
- /etc/default/grub for the controls that ask for it (`212035` to `212055`). When it is a script that does more than setting variables, the result is an `ERROR`.

Of two arguments with one name in a line the last counts (`audit=1 audit=0` fails). A unified kernel image has its arguments inside of the program, which vmsctl does not read, without any entry it cannot tell what will start, an entry that GRUB reads differently from grubby (an empty line before `options`, or a tab after it) says two things, a grub.cfg can read a file that vmsctl does not find (`source`, `configfile`) or variables from one of its own (`load_env -f`), and a grubenv can be a link into an EFI system partition that is not mounted: all are an `ERROR`.

**Commands, libraries and cron.** What `232010` to `232020` and `232190` to `232215` ask of thousands of files, vmsctl finds in one walk, and it lists at most 50 of them for a control:

- As with the STIG's `find -L`, a symbolic link in a directory of commands counts as what it leads to, also outside of it, with everything in a directory. Two kinds of links that `find -L` prints are left out: those that lead nowhere, and those to /dev/null.
  `232015` follows links from the directories of libraries for the mode, and `232020` and `232200` to `232215` do not, as the STIG's commands do.
- `232195` and `232215` accept a group that the system requires, and do not say which. vmsctl accepts one with a name and an ID below 1000, such as `tty`, `utempter` and `ssh_keys` on the programs of Rocky Linux, but not `wheel` and `users`, whose members are people. Whether the program needs
  the group is for you to look at. `232205` accepts only root, as its command does.
- Mounts of the network and of FUSE in these directories are not looked at, as they can hang: the controls are an `ERROR` then, unless a file fails. So they are when a directory cannot be read, when a symbolic link leads through one of another user, who can point it elsewhere at any time, and in a mounted root without one of /usr/bin, /usr/lib64 and the like
  or with a link that leads into an empty directory such as /opt/app, whose disk may not be mounted. A problem in the directories of commands leaves the controls about libraries alone, and the other way round.
  Of the controls about libraries, a problem with a link concerns `232015` alone, as only that one follows them, and `232020`, which shares its list of files that others can write.
- `232230` and `232235` look at what /etc/cron* matches, as the STIG does, and not at the files in the directories. Of a symbolic link both it and what it leads to count. They do not apply on a host without any of them.

**AIDE.** `651010` wants the package. The other five read /etc/aide.conf as the installed version reads it (0.16 or 0.19.2), with the files it includes, groups, `@@define` and conditions:

- **`651020`, `651030` and `651035` fail as installed.** The STIG wants the attribute on every line that selects files, and the file of the package has lines without it, for directories and logs for example. A line that leaves files out (`!`, and `-` since 0.19) selects nothing. vmsctl looks at what the groups come to and not for the word:
  `DATAONLY = p+ftype+sha512` is right for `651020`, and `sha512` in a group that a later line takes away again is not. An attribute whose changes `report_ignore_changed_attrs` keeps out of every report counts as missing.
- **`651025` passes as installed**, as AIDE takes a line for /usr for the six tools, with SHA-512. The STIG shows a line for each tool with ten attributes and accepts other evidence that the tools are protected by a checksum, so vmsctl asks for `sha512` on the line that AIDE uses for the file. Which one that is depends on the directories and the order of the lines, and a line that leaves /usr/sbin out counts too.
- **`651015`** wants a job of root in cron that runs `aide --check` and whose result somebody gets. Once a week is enough, as the STIG's fix says. The result is mailed by cron (unless `MAILTO` is empty) or by the job itself, as in the STIG's example. Only jobs of a few plain shapes **pass**, as a small difference can keep a check from running or its result from being sent. They are:
  - a line in /etc/crontab, /etc/cron.d or the crontab of root, a job of /etc/anacrontab, or a script with `#!/bin/sh` or `#!/bin/bash` and no options that one of these starts directly or through run-parts (whose `sed` has to be in the `PATH`), with the command on a line of its own. In the script, comments, simple variables, `export PATH` and commands such as `echo`, `date`, `logger`, `cd` and `sleep` may come before it;
  - the command is `/usr/sbin/aide --check` (or `-C`, with `--config=/etc/aide.conf` or without), alone or piped through `tee [-a] FILE` and into `mail [-s SUBJECT] ADDRESS`. `nice`, `nice -n N`, `ionice -c3` and `ionice -c2 -nN` may start it. Errors may go to `2>&1` or `2>/dev/null`, and nowhere else;
  - anacron counts when cron starts it every hour with the script of its package, and when /etc/anacrontab has only the variables of the package, without quotes, and hours such as `3-22`, the first one before the second;
  - the crontab of root itself is the only place where cron asks PAM about the account, so /etc/pam.d/crond has to be as in the package, the rules of the included file for accounts, credentials and sessions have to be those of authselect, /etc/security/access.conf has to be without rules, and no limit for open files may be above 999999 or `unlimited`;
  - a report on the standard output that leaves out no attribute (`report_ignore_changed_attrs`), reports in files below /var only, and a database that is complete.
  - A job that cannot work **fails**: no database yet, `aide` without its path (cron looks only into /usr/bin and /bin), no program `mail`, a crontab that others can write, output to /dev/null, the crontab of root when the account or its password has expired, or crond that does not run.
  - **Everything else that has to do with AIDE is `MANUAL`**, also when it works: `set -e`, a condition, a command over two lines, a script that starts another one, errors into a file, other options of `aide`, `mail` or crond, no `sendmail` on the host, or a job of another user. When a job or a timer that vmsctl cannot follow has AIDE or its database in it, no other job passes, as it may make a new database first: the check then finds nothing.
    vmsctl also looks for them in the files that such a job reads with `.`, gives to `sh`, Python, Perl, Ruby, PHP or Node.js, or starts by a relative path or by `PATH`. What a job of root starts in one of these ways and vmsctl cannot find, such as `$COMMAND` or `./run` in an unknown directory, may be anything, so no other job passes then either. That is not so for programs below /usr, which belong to packages, and for jobs of other users without `sudo`.
    So it is for **a timer of systemd**, such as aide-check.timer of the package: its output goes to the journal, and whether anybody is told of it, a scan cannot see.
  - Not looked at: whether the mail arrives, and who reads that of root. The result names the file and the line of the job, never the command.
- **Without AIDE these five are `MANUAL`**, and `651010` fails. The STIG accepts another program that checks the files, and vmsctl does not know the configuration of any other. When there is none, they are findings as well.
- An `ERROR` is a file that AIDE refuses (`aide --config-check` says why; a line whose only checksums are whirlpool, tiger, haval or crc32 is enough for 0.19), lines that a program prints (`@@x_include`; vmsctl does not run it), a condition on the name of the host (`@@ifhost`), an expression such as `(?!...)` where it decides about one of the tools, another version of AIDE, and a script of cron that cannot be read or is longer than 1 MiB.
- AIDE 0.16 also takes the lines after `@@else` when the condition before it is met. vmsctl judges what it does, not what was meant.

**Smart cards and SSSD.** The STIG looks for lines in the files. vmsctl reads /etc/sssd/sssd.conf and /etc/sssd/conf.d as SSSD 2.9 does, and asks whether the line does something. Neither a line of these files nor the name of a section or key is in a result, as they have the password for the directory.

- **`611165`** wants `pam_cert_auth = True`. A line in a comment, in another section, or that a later file takes back does not count, and neither does one that SSSD never uses: it does not start with what is set (`config_file_version = 1`, an unknown service, no domain), `services` has no `pam`, or no login that passes has a PAM rule of `login` or of a display manager ask for the card: after a module that asked for a password, such as pam_unix.so, pam_sss.so takes that password, unless it has `prompt_always`. `sssd.service` has to run. Without SSSD the control fails.
  - **A domain with `id_provider = ldap` or `proxy` needs one more line**, which the STIG does not have: `local_auth_policy = enable:smartcard` in its section. Without it SSSD 2.9 leaves the login to the server, which takes only passwords from it, and never asks for the card (sssd.conf(5)). Domains of Active Directory, of IPA and of the files do not need the line, nor does one with `auth_provider = krb5`. Older versions of SSSD do without it too, but vmsctl does not tell the versions apart.
- **`611170`** passes with `ocsp_dgst=sha512` in `certificate_verification`, and fails with `no_verification`, or `no_ocsp` without `crl_file`. SSSD looks at `pam_cert_verification` of [pam] instead for logins, so that one has to be as strict. Blanks around the second `=` or another case of `sha512` make SSSD ignore the option. Without the line, or with an option such as `soft_ocsp`, the control is `MANUAL`: the STIG then asks how certificates are checked.
- **`631015`** passes with a rule in a section `[certmap/DOMAIN/RULE]` that SSSD surely takes for a domain that it uses. It is `MANUAL` without one, as the STIG then asks how cards belong to accounts, for a domain of IPA, whose server has the rules, and for a rule that vmsctl cannot judge.
  - **The example of the STIG's fix does not work**: SSSD refuses `matchrule = .*EDIPI@mil`, writes `sss_certmap_add_rule failed` into /var/log/sssd/sssd_pam.log and goes on without the rule. vmsctl fails it. `matchrule = <SAN>.*EDIPI@mil` is a rule that SSSD takes.
  - `domains` of a rule is one name for SSSD. A list, as in `domains = a, b`, matches no domain: leave the line out.
- **`631020`** passes when no section has `cache_credentials = true`, or with `offline_credentials_expiration = 1` in [pam]. A section counts also when its domain is not in use. It does not apply without SSSD.
- **`611160`** is what `opensc-tool --get-conf-entry app:default:card_drivers` prints: the first driver of the first block `app default`. Without OpenSC it fails. A list such as `cac, internal` passes, as the STIG accepts it. The environment variable `OPENSC_CONF`, with which a program reads another file, is not looked at.
- Whether the file with the CA certificates (/etc/sssd/pki/sssd_auth_ca_db.pem) is there and has the right ones is for `631010`.
- vmsctl does not look for a wrong value of every setting of SSSD. One that keeps SSSD from starting shows in `611165` on a running host, as `sssd.service` does not run then.
- **Another way of multifactor logins.** The STIG does not apply `611165`, `611170` and `631015` where an approved one is in use. A scan cannot see that: `611165` fails there, as `611175` does without its package, and the other two are `MANUAL`. Record a [waiver](configuration.md#waivers).
- An `ERROR` is a configuration that SSSD refuses (/etc/sssd/sssd.conf has to belong to root, with the mode 0600, and have no line with a mistake) or that vmsctl does not follow (a name of a section with a comma, files of conf.d whose order depends on the language of the system), an `sssd.service` that reads another file or does not run as root, PAM rules in which a module that vmsctl does not know decides whether SSSD asks for the card, `pam_app_services`, a `domain_type` other than posix when no other domain takes cards, a `p11_child_timeout` that is no number above 0, and PAM for SSSD started by a socket. For `631020` it is also a file of /etc/sssd/conf.d that SSSD skips, because of its mode or a mistake, when nothing else turns the cache on. Put the mode right (`chmod 600`) and scan again.

**FIPS and the crypto policy.** The mode of the kernel, the policy and the programs that take it are controls of their own:

- `671010` is about the kernel that runs now (`crypto.fips_enabled`). In a mounted root it is an `ERROR`, whatever the arguments of the kernel in its boot entries say, and it does not apply to an image. A kernel without the setting fails.
- `215105` asks that the policy is FIPS where it is configured (/etc/crypto-policies/config) and where it was applied (state/current): after an edit of the file alone it fails. A subpolicy (`FIPS:OSPP`) fails, as the STIG asks for `FIPS`. The STIG calls SHA-1 in any line a
  finding, and `grep hash` prints one after its own fix: `hash@rpm`, for the signatures of packages, has SHA1 in the policy FIPS that Enterprise Linux ships. vmsctl does not count that line, and counts all others.
- `672020` does not run `update-crypto-policies --check`, which writes temporary files. vmsctl compares the files instead: each in back-ends has to be a link to the one in /usr/share/crypto-policies/FIPS, with the checksum that the rpm database has. That of NSS is a file with the lines of
  local.d/nss-p11-kit.config of the package nss after it, or a link where that is not installed. Other files in local.d fail, also those for NSS, which `--check` accepts. A state/CURRENT.pol that was changed more than a second after the policy was applied is an `ERROR`: run `--check` yourself then.
  An edit within that second, such as one in the same script, is not noticed here; `215105` still finds a weak hash or key size in it.
- `255064` to `255075` ask for a line with nothing but the algorithms that the STIG names; a shorter list passes too. `255065` and `255075` also look at what sshd uses, as a line for `Ciphers` or `MACs` in sshd_config that comes first replaces the policy. What /etc/ssh/ssh_config or a user sets for the
  client is not looked at, nor does the STIG.
- `672055` asks that the line `.include` of openssl.cnf is in the section that OpenSSL uses for the defaults of TLS; in another it does nothing. With a numbered `ssl_conf.2` beside `ssl_conf` the result is an `ERROR`, as either can count. `671020` counts the line in /etc/ipsec.conf alone, and does not apply without Libreswan. `672050` counts the line only in the `options` of BIND, in the file that BIND is started with or one that it
  includes. A line after it that sets something else is not looked at in any of the three.
- Left out: `232040` and `255115` (the modes and owners of the files of cronie, crontabs and openssh-server as `rpm --verify` compares them: vmsctl reads no modes from the rpm database yet).

**Accounts and home directories.** The STIG calls an account interactive when its UID is 1000 or more and its shell is not nologin. vmsctl also counts every account with a login shell, root and those of services too, as the STIG's note asks for. An account with `/bin/false` and a UID of 1000 or more counts, as in the STIG's commands. A line of /etc/passwd whose UID is no number
makes these controls an `ERROR`.

- `411015` and `611080` look at every account of /etc/shadow that is not of the system, locked ones too, and at those of the system that have a password: root with a password and the 99999 days it is installed with fails `411015`, where the STIG leaves accounts of the system out. A date of the last change that is empty or in the future fails `411015` too. A hash in
  /etc/passwd has no age and fails both, and `671015`.
- `671015` asks for SHA-512 alone, so yescrypt fails, which is a strong hash too: FIPS 140-3 does not have it. A locked account passes, whatever hash is behind the `!`. The method is all that a result says of a hash.
- `411045` looks at /etc/group alone, as `pwck` does. A group that only SSSD, LDAP or NIS has fails, and `411110` does not see that such a group shares a GID. The STIG's `uniq -d` for `411110` finds two groups only when their lines follow each other; vmsctl finds them all.
- `411050` reads INACTIVE as useradd does: `35 days`, `"35"` or a value with a blank at its end is no number to it, and the account stays usable. Without the line it fails.
- `232050` and `411070` follow a symbolic link to the home, as `stat -L` does. When the link belongs to the user, who can change where it leads, they are an `ERROR`. A home with the setgid bit (2750) fails `232050`. A home that is not there is a matter of `411065`; in a mounted root whose /home is empty, these controls and those about the files are an `ERROR`. So is a home with `..` in its path: where that leads depends on the links before it.
- `232045` finds what the STIG's `find` does, all files whose name starts with a dot and not only those for a shell, and also looks into ~/.bashrc.d and into homes that are not in /home. It fails on a new installation, as the files in /etc/skel have the mode 0644.
- `411025` and `411055` read the same files, but not those of root, which the STIG's commands leave out as well. Each `umask` and each assignment of PATH counts, also one in an `if` that is never true; a comment, `umask 77`, which is the same as 077, and a umask that takes more away do not. For csh and zsh, `set path = (...)` and `path+=(...)` count too, which the STIG's `grep` for `path=` does not find. The histories `.history`, `.histfile` and `.zhistory` are left out, as `.bash_history` is by the STIG's command: they are what a user typed, not settings.
  A statement that only running it would tell, such as `umask $MASK`, `PATH=$GOPATH/bin:$PATH`, one inside `eval` or an alias, or a variable or alias that stands for the command `umask` itself, is an `ERROR` in a startup file and in the files of the home that it reads; in any other file, only a plain one counts. What the output of a command sets (`eval "$(tool env)"`), and files that a startup file reads from outside of the home or by a variable (`. "$NVM_DIR/nvm.sh"`) or inside `eval` (`eval ". file"`), are not seen; nor are the files of a zsh whose `ZDOTDIR` is another directory, and config.fish of fish. A file read by a relative path is looked for in the home, where a session starts. A startup file that is a link of the user, as a program for dotfiles makes them, is an `ERROR` here and for `232045`: vmsctl follows only links of root.
- `411055` fails for every directory outside of the home, those of the system such as /usr/local/bin too, as the check text says; record a [waiver](configuration.md#waivers) for one that is needed. What PATH had before (`$PATH`) passes, and an empty entry, which is the current directory, fails.

**Sessions, the lock and su.**

- `412055`, `412060` and `412070` ask for `umask 077` in /etc/bashrc, /etc/csh.cshrc and /etc/profile. Every umask command of the file has to set 077, and so has every one in a file that it reads, such as those of /etc/profile.d: one of them would take the value away again. 077 in /etc/profile.d alone is not enough, as the check text looks at the file. What /etc/profile gets
  from /etc/bashrc is left to `412055`, and /etc/csh.login counts for `412060`, as a login shell reads it after /etc/csh.cshrc. A condition around the command is not judged: the files of Enterprise Linux set a umask only where it is 0, and the STIG's own example leaves that. 077 behind a `return` or an `exec` that some sessions may take is an `ERROR`, as they do not get to it. `u=rwx,g=,o=` passes for bash, while csh knows only numbers. A umask that also takes from the user (0177) fails.
  What only running it would tell (`umask $MASK`, an alias, a file whose name a command prints, `eval "$(tool)"`, a `trap` that reads a file, what bash does after an error of syntax) is an `ERROR`. The package environment-modules evaluates what its program prints, which can be a umask. vmsctl knows that there is none in it for version 5.3.0 of Enterprise Linux 9 when the rpm database has the checksums of the program and of Tcl as they are, `initrc`, `siteconfig.tcl` and `rc` in /etc/environment-modules have only comments, no account in /etc/passwd and no directory in /home has a `.modulerc`, and nothing that sets the environment of a login (the startup files, pam_env, the SSH server) loads a module, sets HOME, takes such variables from the user, or names one of environment-modules, of Tcl or of the loader (`LD_`). Otherwise these three are an `ERROR`, and the evidence says what is in the way. csh leaves a file at its first error, and a variable that is not set or a `source` of a missing file is one, so `412060` is an `ERROR` too when a line before `umask 077` may fail: put the umask near the start of /etc/csh.cshrc. A file that not every user can read fails. The STIG raises `000` to CAT I; vmsctl shows the importance of the control as it is.
- `412035` fails when the `TMOUT` that login shells get is above 600 or 0, or does not come from a file of /etc/profile.d whose name ends in `.sh`: a later one in /etc/bashrc fails too. The file has to be readable for every user.
- `412080` asks for 600 seconds in every spelling of systemd (`600`, `10min`, `9min 60s`). A shorter time fails as well, as the check text names the value. The line has to be in /etc and effective: a line with a time that systemd cannot read, such as `600 # ten minutes`, does nothing. Of several, the last counts. systemd stops reading at a broken line (`[Login` without its `]`, `[Login] # comment`, text that is no UTF-8), so a line after one fails, in a drop-in too. systemd-logind takes a new value when it is restarted, which vmsctl does not see. The STIG exempts a host in a cloud that ends sessions
  with `ClientAliveInterval` of the SSH server: record a [waiver](configuration.md#waivers) there.
- `411105` fails for the default directory in any spelling (/var/run/faillock, /run/faillock, a link to it), for one in another file system in memory, now or after the next boot, and for one in /tmp or /var/tmp. `dir` has to be in faillock.conf: `dir=` on a PAM line of the login or the SSH server, which counts more, fails. A directory that is not there passes when pam_faillock can make it at the first failure. When the directory above it is missing too, or it is a link that leads nowhere, no failure is counted at all, and it fails. A tmpfiles configuration of the site that removes the directory is not looked at.
- `431020` applies where SELinux enforces the policy targeted and pam_faillock is used, as the STIG says. It looks at the directory of `dir` alone, and fails without one or when the directory is not there. In a mounted root it applies when one entry of the boot menu or more starts SELinux enforcing, whatever the others do, and without a boot menu when /etc/selinux/config says so. It is an `ERROR` when that cannot be told.
- `431015` reads SELINUXTYPE as libselinux does: the last line counts, and `"targeted"` in quotes is another name. Without a line it fails, though SELinux takes targeted then. In a container on a machine with SELinux it is an `ERROR`. In a mounted root an entry of the boot menu with `selinux=0`, an `lsm=` without selinux or, without `lsm=`, a `security=` for another module fails it, also when the file says permissive. So does an entry without these arguments whose kernel was built to start without SELinux (/boot/config-VERSION). It is an `ERROR` when what an entry starts cannot be told, as with a list that names another large module before selinux.
- `432035` asks that /etc/pam.d/su itself has the line for pam_wheel and that the line keeps others out, for `su -` too: `optional`, `trust`, a sufficient rule before it or a group that everyone is in fails, where the STIG's `grep` finds the line. So does a line for another group than wheel, and one before it that lets another group in without a password (`trust`). A group whose members only a directory service knows is an `ERROR`.
- `611135` takes the first `crypt_style` of `[defaults]`, as libuser does, and does not apply without the package libuser. `sha512 # comment` is no method for libuser and fails. A tool that is started with LIBUSER_CONF reads another file, which is not looked at.

**The PAM files system-auth and password-auth.** The STIG asks for lines in the two files by name. vmsctl reads each file by itself, with the files that it includes, runs its lines as PAM does, and asks that they work and not only that `grep` finds them:

- `611030` and `611035` ask for a `preauth` line of pam_faillock before the first one of pam_unix, an `authfail` line that a wrong password gets to, and an account line that a login gets to, which clears the count. An `optional` preauth, a rule that skips the lines for some services or accounts (also for some of those that run `su`), an account line behind one that ends the stack for local users, two lines with different directories, and what never locks (`deny = 0` or more than 1024, `fail_interval = 0`, a `dir` where pam_faillock cannot write as the directory above it is not there) fail. What the
  number is and where it is written are matters of `411075`. A line that skips pam_faillock for root alone is not seen.
- `611040` and `611045` ask that a password which pam_pwquality rejects is not stored. `optional`, a line after pam_unix, a pam_unix without `use_authtok` after a `required` line, and `enforcing = 0` fail. A rule before it that may skip it for some accounts, such as one of pam_succeed_if, is an `ERROR`, unless those accounts cannot change a password then: pam_unix with `use_authtok` or `use_first_pass` fails when nothing has asked for one.
- `671025` takes the last hash option of the pam_unix line, as pam_unix does: `sha512 yescrypt` is yescrypt and fails. An `ENCRYPT_METHOD SHA512` in /etc/login.defs does not make up for a missing `sha512`. Two lines of pam_unix that both run with different options are an `ERROR`.
- `611050` and `611055` count `rounds=` only in the file itself: these two have no exception for an included file. The last `rounds=` of the line counts, and it has to be digits alone. 100,000 rounds that pam_unix takes from `SHA_CRYPT_MAX_ROUNDS` in /etc/login.defs work and fail all the same, as the check text asks for the line. The hash has to be SHA-512, on the line or by `ENCRYPT_METHOD`: with `yescrypt` the
  number does nothing. No profile of authselect sets rounds, so these two need one of your own (`authselect create-profile`).
- `611025` looks for `nullok` in the options of every line, whatever its type and module, in any case and also as a part of a word (`nullok_secure`), and for `nullresetok`, which lets in with an empty password that has expired and which the STIG's `grep` does not find. The services login, sshd, su, su-l and passwd count too, not the other files of /etc/pam.d. The STIG's `grep` also prints a comment with the word; for vmsctl it does not count.
- `611010` asks for `retry` from 1 to 3 in pwquality.conf or pwquality.conf.d, and that pam_pwquality uses such a number in both files, as an option `retry=` of the PAM line counts more: `retry=3`, which the package pam writes, passes and `retry=5` fails. Of several lines of pam_pwquality, the highest number counts. Whether pam_pwquality rejects anything is a matter of `611040` and `611045`.
- A file that is not there, or a link that leads nowhere, fails all of them but `611025`, which is an `ERROR` when a service includes it or neither file is there. A line that PAM cannot read, a line that goes on in a blank one or in a comment, an included file that is not there, and a module whose path is outside the directories of the system (`/opt/m/pam_faillock.so`) are an `ERROR`.

**The desktop (GNOME and GDM).** `271010` to `271115` do not apply on a host without a graphical interface, as the STIG says. vmsctl takes a host for one without it when there is no GDM or GNOME Shell, no other login screen (SDDM, LightDM, LXDM, XDM), no X.Org server and no
session in /usr/share/xsessions or wayland-sessions. Xvfb and the libraries of X alone are no graphical interface; `215070` looks at the package. With another desktop than GNOME, which is all that the STIG has commands for, they are an `ERROR`, and the message names the file that was found. On a host with GNOME and a session of another desktop (such as Plasma), what is wrong for GNOME fails and the rest about sessions is an `ERROR`, as the other desktop does not follow these settings;
the same goes for the login screen where another one is installed beside GDM.

- vmsctl does not run `gsettings`. It reads what `gsettings` reads: the dconf profile for users (/etc/dconf/profile/user), the compiled databases that it names, their locks, and the default of the installed version. So a file in /etc/dconf/db/local.d counts only after `dconf update`, a value
  in the database that comes first in the profile counts before the others, a lock hides the values of the databases before it, and a number without `uint32` does nothing: the default counts then.
- The controls about a value pass where the default is right, as `gsettings get` prints it: `271055`, `271065` and `271075` pass on a new installation. Where nothing locks the setting, what the accounts of /etc/passwd have set for themselves counts as well, and a database of theirs that cannot be read is an `ERROR`.
  With the locks that the STIG asks for, vmsctl does not look into the homes of users at all. The accounts of a directory (LDAP, SSSD) are not looked at: a note in the result says so, and a `+` line of NIS in /etc/passwd makes it an `ERROR`.
- `271010`, `271011`, `271095` and `271115` are about the login screen, which reads a profile of its own (/usr/share/dconf/profile/gdm, with the database `gdm` first). The value has to be right there and in the profile for users, where the STIG's command looks. Of accounts, only what root and gdm have set counts here.
- `271011` compares the text by the SHA-256 checksum of its words, so other line breaks and blanks pass. The evidence has the checksum, not the text.
- The controls about locks (`271015`, `271025`, `271035` and so on) ask for the lock in the compiled database and in a file of its directory `locks`: without the file it is gone after the next `dconf update`. The database can be any that the profile names, such as `distro`, where authselect writes.
- `271090` compares times, as the STIG does, and also looks at the files in `locks`, at directories whose database was never made and at the time of the directory itself, which changes when a file there is removed or renamed (an editor that makes a file of its own beside the one that is opened changes it too: run `dconf update` again). A file that was copied there with an old time (`cp -p`) is not noticed by either; its values do not count for the other controls until `dconf update` runs.
- `271105` accepts no shortcut for logging out at all, not only none with Ctrl-Alt-Delete. `271040` needs the line `AutomaticLoginEnable=false` in the section `[daemon]`, and also fails with `TimedLoginEnable=true`; on a running host /run/gdm/custom.conf can make it fail too, but not pass. `271085` asks for the lock alone, as the STIG's command does, and not for a blank picture.
- `gsettings set`, which the STIG gives as the fix for `271095` and `271105`, changes only the account that runs it. The login screen and all others keep the old value, so both fail until the value is in a database of the host.
- An `ERROR` is also: a profile that does not begin with a database of the user, one that users get from `DCONF_PROFILE` (in /etc/environment, /etc/security/pam_env.conf, or a file for all shells such as those of /etc/profile.d) or from /run/dconf/user, databases of more than 8 MB each or 64 MB together, and a database that is damaged. What a user changes in the own session, by `DCONF_PROFILE`, `XDG_CONFIG_HOME` or a file `dconf/profile` in /run/user, is not seen, by the STIG's commands either: dconf lets a user get around the locks that way.

**Time, logs and recovery.** These read what the programs read, so a line in another file than the one that the STIG's `grep` looks at counts as well:

- `252025` and `252030` take the last line for `port` and `cmdport` in /etc/chrony.conf and the files of its `include` and `confdir`. chronyd refuses to start with a comment behind the number, so `port 0 # closed` fails. They do not apply without chrony, which `252010` fails. A host that is a
  time server for others needs a waiver for `252025`: the STIG does not apply it there, and a scan cannot tell who the clients are. `ptpport`, which the STIG does not name, is not looked at.
- `652025` fails for every line outside of a comment that names a module or directive for messages of the network, as the STIG's command does, and also for imptcp, imgssapi, imdtls, imhttp, imczmq, imzmq3 and im3195. A line between `/*` and `*/` counts too, and so does an input for the loopback address alone, and a line that has such a name in a filter or a file name.
  An include that is not one whole statement in a line of its own is an `ERROR`. Without /etc/rsyslog.conf the control does not apply. A log server needs a waiver.
- `chronyd` or `rsyslogd` that its unit starts with another configuration file, or with options that vmsctl does not know, makes these controls an `ERROR`.
- `611195` and `611200` look at the command that systemd ends up with, where the STIG's `grep` finds the word sulogin in any line of two places. A drop-in that starts a shell fails although the file of the package still has the line, and so does one that adds a second `ExecStart=` without an empty one before it:
  systemd refuses such a unit. `SYSTEMD_SULOGIN_FORCE` and `sulogin --force` fail, as they let anybody in when root is locked, as long as a unit or system.conf sets them; `systemd.setenv=` on the kernel command line is not looked at. A masked unit starts no shell and passes.
  Another command in the unit, such as one of `ExecStartPre=`, can be a shell and is an `ERROR`. What else emergency.target and rescue.target start is not looked at (`211055` is about the debug shell), nor are other units that the service itself brings in, such as with `Wants=` or `OnFailure=`.
- `652030`, `652040` to `652055` and `652060` follow each message through /etc/rsyslog.conf and the files that it includes, as rsyslogd 8.2604 of Enterprise Linux 9 does: selectors, conditions, `stop`, `~`, `&`, rulesets and `call`, in the order of the lines. The STIG's `grep` finds a line that a `stop` before it makes useless; these controls fail then.
  - `652030` and `652060` want all priorities of auth, authpriv, daemon and cron in a file or on another host, by one line or by several. The default configuration has only the priorities from info for auth and daemon, so `652030` fails after installation. `652060` passes there.
  - `652055` wants the messages that audit records come in (the syslog plugin of auditd can use the facilities user, auth and local0 to local7, with the priorities info and notice) on another host over TCP. `652050`, `652045` and `652040` then look at each connection that carries them, and fail when there is none. While vmsctl cannot tell whether these messages all get there, right settings are an `ERROR` as well.
  - **`StreamDriver.Mode="1"` and `StreamDriver.AuthMode`, with a dot, are an `ERROR`**, although the STIG's text accepts them: rsyslog 8.2604 takes them in an action without a word and sends plain text. Write `StreamDriverMode="1"` and `StreamDriverAuthMode="x509/name"`.
  - The setting has to be there, also where the default is the same. The STIG's lines `$ActionSendStreamDriverMode 1` and `$ActionSendStreamDriverAuthMode x509/name` work only for lines of the old notation after them, such as `*.* @@logs.example.com:6514`. An `action()` needs its own parameters. `$DefaultNetstreamDriver gtls` counts for both.
  - An `ERROR` is also: a filter on the text, the program or the sender that decides whether such a message gets anywhere (one that only picks the file is fine, as in `if $programname startswith "haproxy" then /var/log/haproxy.log` with `& stop`), a line that rsyslogd refuses or that stops it, another output module that can send messages to other hosts, such as omrelp, and
    `lookup()`, `foreach` and the like. The message says which line it is, not what is in it.
  - A connection that can never be made is an `ERROR` as well: mode 1 with the driver ptcp, a driver whose package is not installed (rsyslog-gnutls), a server that is to be checked without `DefaultNetstreamDriverCAFile`, or a certificate file that is missing.
  - rsyslogd turns an action off when it does not like one of its values, and other values lose messages without a word. vmsctl knows which parameters and values are harmless, and **any other one is an `ERROR`**, such as `networkNamespace`, a port that is a name, another user (`$PrivDropToUser`), `abortOnUncleanConfig="on"` or `zipLevel` and `rotation.sizeLimit` for a file.
    So is a unit that starts rsyslogd as another user, without the network, with `ProtectSystem=strict`, `ReadOnlyPaths=` or other files than those of the host, and a log in /home or /root, which systemd lets rsyslogd only read on Enterprise Linux.
  - **An action that sends to another host needs a queue.** With `action.resumeRetryCount` (`$ActionResumeRetryCount`) and no queue, rsyslogd waits for a server that does not answer, and writes nothing into the local files either until it does. `652030` and `652060` do not look at that, as a scan cannot tell whether the server answers. `queue.type="LinkedList"`, or `$ActionQueueType LinkedList` before the line,
    keeps the local files going.
  - Not looked at: what a template puts into a line, the certificates and whether their names match `StreamDriverPermittedPeers`, whether the other host answers, whether auditd passes its records on (`/etc/audit/plugins.d/syslog.conf`), and whether journald hands messages to rsyslog (`ForwardToSyslog=` when it reads /run/systemd/journal/syslog). Without /etc/rsyslog.conf the controls do not apply.
- Left out: `291015` to `291030` (USBGuard). The STIG makes an exception for a virtual machine without USB devices, and vmsctl does not look for these yet.

**Packages, boot, network, mail and the files of SSH.**

- `214015`, `214020` and `214035` read [main] of /etc/dnf/dnf.conf as dnf does: 1, true, yes and on in any case, and nothing else. dnf passes over `gpgcheck=1 # on` and takes its default, so the control fails. The STIG does not name `on`, which dnf takes. A line that dnf cannot read stops dnf and is an `ERROR`. Options of a command (`--nogpgcheck`) are not looked at.
- `214025` wants `gpgcheck` in every repository: one without the line fails although the setting of [main] counts for it, as the STIG asks for the line, and so does one that is turned off. It looks where `reposdir` says, and at repositories in dnf.conf. A .repo file with a line that dnf cannot read is an `ERROR`, unless another repository fails. A result has the names of repositories, never their addresses.
- `211030` follows the links as `systemctl get-default` does. A workstation needs a waiver. `systemd.unit=` on the kernel command line is not looked at. `211035` does not apply while the kernel is in FIPS mode, as the STIG says, and also wants rngd at the next boot. In a mounted root, where the mode is not known, a missing rngd is an `ERROR`. rngd does not start in a container.
- `251030` takes the first line for `FirewallBackend`, as firewalld does. Without a line firewalld uses nftables, but the control fails.
- `252020` wants `maxpoll` of 16 or less on every line `server`, `pool` and `peer`, one line `server` at least, and looks into the files of `include`, `confdir` and `sourcedir` too, where the servers from DHCP are. `pool` alone, as installed, fails. A line that chronyd does not start with, such as an unknown option or a value out of range, is an `ERROR`, and so is a server that is `offline`, which chronyd asks only after a command. When all of that is right the control is `MANUAL`, with the names of the servers: whether they are the time source that your organization approved,
  a scan cannot tell. Record a [waiver](configuration.md#waivers) once you have looked.
- `252035` counts different addresses in /etc/resolv.conf that the C library uses. The loopback addresses are one server together, so **the stub of systemd-resolved (127.0.0.53) alone fails**, however many servers it asks. Another address of the host itself, such as the one of its network card, counts as a server: vmsctl does not look at the interfaces. The STIG does not apply the control where a cloud gives a single address that is always there. A scan cannot tell: record a waiver there, and for a local resolver with several servers. The control does not apply when /etc/nsswitch.conf has no DNS for `hosts`.
- `252040` puts the files of NetworkManager together in its order, drop-ins of packages and /run included. Without a line for `dns` it fails, as installed: `NetworkManager --print-config` shows none then. A drop-in with a condition (`[.config]`) that sets `dns` is an `ERROR`, and so is a file of the old name nm-system-settings.conf.
- `252050` fails without the setting, as every host may connect then; `postconf -n` prints nothing for it. It also looks at the smtpd services in master.cf, at other instances that are started, and at a `mynetworks` with every address (one in a table, or with a network larger than /8, is an `ERROR`). A server that takes mail from others needs a waiver. `252060` takes the first entry for postmaster in /etc/aliases, as `newaliases` does. It is an `ERROR` when Postfix looks
  into another table first, when its table is older than the file or than the last change of it (`cp -p` keeps an old date), or when `newaliases` does not make that table (`alias_database`). Both are an `ERROR` when postfix.service starts Postfix with another directory for its configuration (`-c`, `MAIL_CONFIG`). No other value of either is shown, as an alias can be a command and a restriction can have a password. `virtual_alias_maps`, which can send the mail elsewhere before, is not looked at. `252060` applies without Postfix too, as the STIG says nothing else. Whether anybody reads the mail of root is not looked at.
- `252070` and `252075` find anything of that name on the disks and in memory (/dev/shm too), also a directory. A mount of the network or of an unknown kind that vmsctl does not enter makes them an `ERROR`, unless a file was found elsewhere. The storage of container engines is not looked into, nor are the root directories of containers in it; an overlay anywhere else is an `ERROR`. The `find /` of the STIG finds such a file in an image or a volume as well. They are the only controls of this profile for which vmsctl walks all file systems, which takes minutes on a host with millions of files.
- `255105` and `255110` look at everything in /etc/ssh/sshd_config.d, also in directories below it and at files that sshd does not read, and at what a link leads to. Files that `Include` names elsewhere are not looked at.
- **`255120` fails as installed**: Enterprise Linux 9 makes the private host keys 0640 with the group ssh_keys, and the STIG wants 0600. `chmod 0600 /etc/ssh/ssh_host_*_key` fixes it; sshd-keygen makes a new key 0640 again. Host keys elsewhere (`HostKey`) are not looked at, nor does the STIG.

**Exceptions with documentation.** For several controls the STIG accepts what it forbids when the need is documented with the ISSO: a forbidden
package, core dumps, X11 forwarding, GSSAPI. vmsctl cannot see such a document, so the control fails until a waiver records the reason. A few controls do not
apply in cases that a scan cannot see either, such as another multifactor method for `255035` or central account locking for `411085`, or IPv6
turned off with `net.ipv6.conf.all.disable_ipv6` for `254010` to `254040`: use a waiver there too. Waive the control, not the check: many controls share one check with
other parameters (`files.path-perms`, `packages.absent`, `ssh.setting`), and a waiver of the check accepts them all.

**Stricter than the STIG:**

- The services must be enabled as well as active, so that they run after a reboot too (`services.unit-active`). In a mounted root, where nothing
  runs, only that is checked.
- `213115` (kdump) and `213100` ask for a masked unit also when the unit does not exist or when `213040` already turns core dumps off.
- The SSH controls also fail when a `Match` block sets another value for some users, and are `MANUAL` when the host starts another SSH server
  (dropbear), whose settings a person has to look at. An option on the server's command line
  (`-o`), which replaces the line of the file, fails. Without any SSH server they do not apply, and `255010` fails.
- The lock controls ask that pam_faillock is in the PAM stacks of the login and of the SSH server and really locks, not only that faillock.conf has the
  line; an option on the PAM line, which replaces the file's, fails. They judge the lock of ordinary accounts: a line of the stack that skips pam_faillock for
  root alone is not seen, and `411080` says only that faillock.conf has `even_deny_root`, as the STIG's check does. The password controls ask the same of pam_pwquality, and a credit of 0 or
  `maxrepeat = 0` fails.
- `411030` and `411065` look at all accounts and at all with a login shell, not only at those of people; `611155` also finds an empty field in /etc/passwd.
- `215060` fails for a TFTP server in secure mode too.
- `231010` to `231035` fail for a directory that is mounted but on the same file system as the directory above it: a bind mount of the same disk, or a Btrfs subvolume. `mount` lists
  both. `231030` looks at the directory of `log_file` in auditd.conf, which has to be for the audit log alone: /var/log fails, and a directory on another file system than the
  system's, such as /audit/log on /audit, is an `ERROR`, as vmsctl cannot tell what else is there. In contrast `231160` to `231170` are about /var/log/audit itself.
- The audit controls about auditd.conf look at what auditd uses, the last of two lines, and count no default. The STIG gives an exact value for some, and a value that is safer in its place fails as well: `admin_space_left` has to be `5%`
  (`653045`), `admin_space_left_action` has to be `single` and not `halt` (`653050`), `space_left` has to be a percentage, 25 or more, and not megabytes (`653035`), and an action that runs a program (`exec`) fails. A value that auditd
  does not know fails and is not shown. A file with a line that auditd does not start with, such as `freq=50` without blanks or a misspelled name, is an `ERROR`.
- `653070` passes for `root`, and is `MANUAL` for another account: whether its mail is read by the people who look after security, a scan cannot tell. Without a line it fails.
- `653095` fails for `flush = none` and without a line for `flush` as well: `freq` does nothing then.
- With `local_events = no` or `write_logs = no` nothing gets into the log, so the controls about audit rules are an `ERROR` beside the `FAIL` of `653075` or `653105`.
- `653120` fails without `audit_backlog_limit`, where the kernel keeps only 64 records; the STIG's command finds only a value that is too small. `212050` fails when `nopti` or `mitigations=off` is beside `pti=on`.
- The modules need both lines, `install` with /bin/false or /bin/true and `blacklist`, and must not be loaded now. The first `install` line that modprobe reads counts, so one of another file that runs another command fails the control.
- `213095` and `412040` ask for a line for everyone (`*`, `hard` or `-`), also ask that no line of any type has a higher value for somebody, and that pam_limits is in the PAM sessions of the login and of the SSH server, which has to use PAM (`UsePAM yes`). `alice -` in limits.conf takes all limits from an account and fails both.
- The sudo controls follow the files that sudoers includes, as sudo does (a setting in a file that others than root can write to does not count, as sudo passes over it), and read the other files of /etc/sudoers.d as well, such as `90-x.conf`, which sudo passes over. `432015` and `432020` fail when a line for one user, host or command sets another value.
  `432030` also finds a line for everybody that is written in another way, such as by an alias, with a tag or for one host. Without /etc/sudoers they do not apply. A `Defaults` line with an error of syntax, such as a comma at its end, does not count, as sudo passes over it. The rules that sudo gets from LDAP or SSSD are not seen; with only `sudoers: sss` in /etc/nsswitch.conf sudo does not read the files, and what vmsctl says about them does not hold.
- `213085`, `213090` and `213095` do not apply when `213040` turns core dumps off in the running kernel, as the STIG says. In a mounted root the configuration of sysctl tells.
- `231065` to `231075` look at the NFS shares that are mounted now as well as at /etc/fstab, and `231200` at the lines of /etc/fstab as well as at what is mounted.

**Where the STIG's command can print something else:**

- `213085` and `213090`: the STIG looks at /etc/systemd/coredump.conf alone, and systemd reads the drop-ins of coredump.conf.d after it. vmsctl judges the last line, in whichever file of /etc it is: `ProcessSizeMax=0` in a drop-in passes although the file of
  the package has `ProcessSizeMax=1G`, and `1G` in a drop-in fails although the file has 0.
- `grep` over sudoers also prints comments, such as the `# %wheel ALL=(ALL) NOPASSWD: ALL` that the package ships. vmsctl reads the lines as sudo does: a comment does not count, and `432025` and `611085` pass there.
- `213110` needs a running host, as the processor is not in the files: in a mounted root it is an `ERROR`.
- `grep` over the SSH files shows every line, and sshd uses the first. `/etc/ssh/sshd_config.d/50-redhat.conf` has `GSSAPIAuthentication yes` and
  `X11Forwarding yes`; a `no` in a file that is read before it (`00-stig.conf`) is what the server does, and vmsctl passes `255135` and `255155`. An
  assessor who counts every line asks you to remove the others as well.
- `411035` passes a system account whose shell is `/bin/sync`, `/sbin/halt` or `/sbin/shutdown`, under any name: they run one command and give no
  interactive shell. The STIG's command leaves out only the accounts named sync, halt and shutdown.
- `unlock_time = never` is the same as 0 for pam_faillock and passes `411090`.
- The audit rules are the ones that the host loads at boot, as in the Ubuntu profile, and not the running ones that `auditctl -l` prints. What the section above
  says about audit rules holds here as well, but for the paths: the STIG of RHEL has them under /usr (`/usr/bin/su`).
- A system call has to be recorded for 64-bit and for 32-bit programs, in one rule or in several. A rule that records more passes too, such as one without the auid filters or with `auid>=500`, where a comparison with the
  STIG's line letter by letter would not find it. The rules of `654010`, `654070` and `654097` must have a filter for the same fields as the STIG's (`-C uid!=euid` and `euid=0`, `exit=-EPERM` and `exit=-EACCES`, `subj_type=crond_t`); another operator or value passes when it lets through every event that the STIG asks for, such as `exit!=0`, `euid<1000` or `subj_type!=sshd_t`. A rule with the names of
  calls and without `arch=` does not count for 32-bit programs, as it has the numbers of the 64-bit calls. `654100` passes with the auid filters, which the STIG has for the other commands but not for this one.
- On 64-bit ARM there is no `chmod`, `chown`, `lchown`, `open`, `creat`, `rename`, `unlink` or `rmdir` for 64-bit programs, and the STIG's rules as they are stop `auditctl` there. vmsctl asks for the calls that the machine has; take the others out of the rules with `arch=b64`.
- `654097` fails without an SELinux policy on the host, and when the running kernel has no SELinux (`selinux=0`, or a container on such a machine): no program has the type `crond_t` then, so the rule records nothing. With `SELINUX=disabled` in /etc/selinux/config the kernel still has SELinux but loads no policy, also when one is on the disk, and `auditctl` stops at the rule: that is an `ERROR`.
- Only the files in /etc/audit/rules.d itself count, not those in a directory below it: `augenrules` does not read them.
- `653055` looks at `max_log_file_action` alone, as the STIG does. With `num_logs` below 2 auditd does not rotate the log, also with `ROTATE`.
- A `never` rule before the rule for a system call can keep its events out of the log: the control fails when it matches all of them, and is an `ERROR` when it may match some, such as one for a user or a path.
- `653080` to `653090` need an audit log. Before auditd has written one, and when it is a symbolic link, they are an `ERROR`, where `find` prints nothing and `653090` passes. `653090` counts every file below the directory of the log, and like `653110` it looks at the mode alone, not at who owns the file. auditd makes the log 0640 when
  `log_group` is not root, and that fails, as the STIG asks for 0600.
- `stat` prints nothing for a file that does not exist, and the check texts call it a finding when the right value is not printed. vmsctl says `NOT_APPLICABLE` for
  a file that a host can do without, since nobody can read or change what is not there: the backups that the account tools leave (`/etc/passwd-` and the like), grub.cfg, /var/log/messages,
  /etc/audit and an audit tool or rsyslogd that is not installed (the others of `232035`, `232220` and `232225` are still judged, and the package has a control of
  its own). Without /etc/shadow, /etc/gshadow, /etc/group, /etc/passwd or /var/log the result is `ERROR`.
- `stat` prints the owner and the mode (777) of a symbolic link, and vmsctl those of the file that a link of root leads to. A link of another user, or one that leads nowhere, is an
  `ERROR`. With an ACL, the group digit of the mode is the most that the entries can give, for `stat` and vmsctl alike: `setfacl -m u:bob:rw /etc/group` makes it 0664 and
  fails `232055`; a user who may read /var/log/messages by an ACL is within the 0640 of `232030` and passes. An ACL is in no evidence.
- In a mounted root (`--root`) with an empty /var/log or /boot, the controls about what is there are `ERROR`: they are often file systems of their own, and an empty
  directory is what is left when they are not mounted. Mount them below the root before the scan.
  Only an empty mount point is noticed: where old files are left in it, vmsctl judges those and does not see that the file system is missing.
- `231080` to `231090` ask about removable media, which a line of /etc/fstab does not name. Lines for /media, a CD, DVD or floppy drive and ISO 9660 count, and on a running host those for a disk
  that the kernel calls removable, that is on USB or that is a memory card. A line for a disk that cannot be asked (it is not there, or a root is scanned) and that does not have the option is `MANUAL`, unless it is for a directory of the
  system. The STIG's own example has `owner`, which implies nodev and nosuid: vmsctl passes `231085` and `231090` for it also without the two words.
- In a mounted root, a line for `/dev/mapper/<name>` or another kind of disk that is seldom on USB counts as a fixed disk, also when an encrypted USB disk has that name, unless the name has `luks`
  in it. On a running host the kernel is asked.
- A mount point whose path is so long that the name of its mount unit has more than 255 bytes (about 20 Korean characters are enough) is judged by its line in /etc/fstab. systemd shortens the name of such a
  unit, and vmsctl does not look for a mask or a drop-in under the shortened name.
- In a container, Docker mounts /etc/hosts, /etc/hostname and /etc/resolv.conf from a disk of its host without nodev, so `231200` fails there, as the STIG's command lists them.
- A scan without root cannot look into /boot/grub2, so `212025` and `212030` are `ERROR` there.
- A kernel parameter that does not exist, such as the `net.ipv6` ones when IPv6 is off at boot (`ipv6.disable=1`), makes the result `ERROR`, not a
  pass. So does one that vmsctl may not read: `net.core.bpf_jit_harden` needs root.

The profile was checked on Rocky Linux 9.8 with systemd running, as installed and after the STIG's fixes, against the STIG's own check commands for 133 of its controls;
the 34 of `files.path-perms` as installed, with each file loosened or given to a user, and without the files;
the 35 about file systems as installed, with a disk for each directory mounted as the STIG asks, and the same without the options, on the running system and with `--root`;
the 35 about auditd.conf, the audit log and the rules added with them on Rocky Linux 9 in a container for x86-64 as installed, with the STIG's own lines, and with each of them taken back one at a time (the audit rules against the merged
rule file, as `auditctl -l` needs the audit system of the machine), and the STIG's rules without the missing calls on 64-bit ARM;
the 28 about the arguments of the kernel, its modules, core dumps, limits and sudo on Rocky Linux 9.9 in a container, with the boot entries that kernel-install and grub2-mkconfig wrote (a rescue entry too), as installed, after the STIG's fixes (with `grubby` itself), and
with each of them taken back one at a time. A container does not start the kernel of its entries, so a reboot with the new arguments was not tried on a machine;
and the 21 about commands, libraries, cron, FIPS and the crypto policy in the same way, with bind and libreswan installed, 34 changes one at a time, and as a mounted root. FIPS mode itself was not turned on: `671010` was checked with files that say so.
The 23 about the desktop were checked on Rocky Linux 9.9 in a container with the packages gdm and gnome-settings-daemon, against what `gsettings` and the STIG's other commands print: as installed, after the STIG's fixes, with 24 changes of one value or one lock,
and with 23 other states (other databases, profiles and accounts, files without `dconf update`, another desktop or login screen). No desktop was started there.
The 18 about packages, the network, mail and the files of SSH were checked on Rocky Linux 9 in a container with dnf, NetworkManager, firewalld, chrony, Postfix and rng-tools, against dnf itself, `NetworkManager --print-config`, `chronyd -p`, `postconf`, `postmap`, `systemctl get-default` and the C library: as installed, after the STIG's fixes, with 27 changes one at a time, and
as a mounted root. rngd does not start in a container, so a host where it runs was not tried.
The 12 about accounts and home directories were checked on Rocky Linux 9 in a container against `pwck`, `useradd -D` and the STIG's `awk`, `find`, `stat` and `grep`: as installed, after the STIG's fixes, with 66 changes one at a time, with 52 lines in the startup files, and as a mounted root.
The 10 about sessions, the lock, SELinux, su and libuser were checked on Rocky Linux 9 in a container against bash, tcsh, systemd-logind, pam_faillock, libselinux and libuser themselves: as installed, after the STIG's fixes, with 67 changes one at a time, and as a mounted root. The kernel there had no SELinux,
so `431015` and `431020` were checked with a mounted root, and labels only in tests.
The 9 about the PAM files were checked on Rocky Linux 9 in a container against pam_unix, pam_faillock and pam_pwquality themselves, by logins and new passwords through each file: as installed, after the STIG's fixes, with 140 changes one at a time, with every feature of the three profiles of authselect, and as a mounted root. SSSD, winbind, fingerprint readers and
security keys were not there.
The five about AIDE were checked on Rocky Linux 9 in a container: what vmsctl makes of some 50,000 generated configurations was compared with AIDE 0.19.2 and 0.16 themselves, and some 13,000 generated jobs of cron that vmsctl passes were run with programs in the place of mail and sendmail that kept the mail. The rules for the account of root were checked with crond itself.
The five about smart cards and SSSD were checked on Rocky Linux 9 in a container without a card reader: 7,800 generated configurations were compared with what SSSD 2.9.9 makes of them, some 1,600 with whether SSSD then takes certificates, 8,000 rules for certificates with `sssctl cert-eval-rule`, and 8,000 files with `opensc-tool` 0.23.
Logins were tried with a stand-in for the program that reads the card, for the providers `files` and `proxy`. No real card was tried, and no domain of LDAP, Active Directory or IPA: for those vmsctl goes by the manual and the source of SSSD.
