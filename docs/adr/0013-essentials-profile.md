# 0013. The essentials profile

- Status: Accepted
- Date: 2026-11-07

## Context

The only profile is `kisa-2026` (ADR 0007), the Korean CII guide. It is the right first profile, but its
control IDs mean nothing to most users, it follows the structure of one national guide, and it has two
SSH checks. The vision says the same checks map onto other baselines; a short, neutral profile is the
first of them, and a way for a user outside the KISA context to get a useful result from `hostlint scan`.

## Decision

- A second built-in profile, **`essentials`**, with 20 controls (`ES-01`–`ES-20`, 22 since revision 2: see the amendment) over the existing checks
  and eight new SSH checks. The IDs, titles and grouping are hostlint's own; nothing is copied from a
  benchmark (VISION principle 5). It is selected with `--profile essentials`; **the default stays
  `kisa-2026`**, so no existing scan, result or golden changes.
- New SSH checks: `ssh.password-authentication`, `ssh.permit-empty-passwords`, `ssh.x11-forwarding`,
  `ssh.max-auth-tries`, `ssh.ignore-rhosts`, `ssh.hostbased-authentication`,
  `ssh.permit-user-environment`, and `ssh.match-hardening`, which lists the `Match` blocks that undo any
  of them (a global value alone would pass while a `Match` block re-enables the weak setting for a group
  or a network). They use the existing `sshd` facts: no collector changes.
- **No false PASS for passwords.** `PasswordAuthentication no` alone still lets a password be typed
  through PAM with keyboard-interactive authentication, so `ssh.password-authentication` requires that
  one to be off as well (`ChallengeResponseAuthentication` before OpenSSH 8.7). Where sshd's own defaults
  are not known (a mounted root or an image), an unset keyword is `ERROR`, as for the existing checks.
- The first value of a keyword in the configuration wins, as sshd reads it; the collector already
  reports that, and a real Debian configuration, whose stock `X11Forwarding yes` comes before a later
  `X11Forwarding no`, fails `ssh.x11-forwarding` correctly.
- The end-to-end tests compare both profiles with goldens, for every supported distribution and for an
  image scanned from `docker save`.

## Consequences

- A user can run `hostlint scan --profile essentials` (also as `profile:` of the GitHub Action) and read
  20 controls instead of 67.
- Another profile means another set of goldens to review when a check changes.
- Not decided: a profile that maps CIS benchmark control IDs (IDs only, ADR 0003), and making
  `essentials` the default outside Korea.

## Amendment: kernel parameters (revision 2)

`essentials` revision 2 adds two controls, `ES-21` (the network stack) and `ES-22` (what the kernel lets
unprivileged code see and do), over eleven new `sysctl.*` checks and a `sysctl` collector. The collector reads
a fixed list of fifteen parameters, never a path a rule or a file chooses: on a running host from `/proc/sys`
(the kernel is the truth, and a parameter it does not have is absent, so a check cannot decide), on a mounted
root from the files of sysctl.d(5) in the order systemd-sysctl applies them (a file of an earlier directory hides
the one of that name later, a link to `/dev/null` masks it, `/etc/sysctl.conf` last, the last line wins; a
wildcard key is not read as setting any parameter, so what only a wildcard sets stays unknown instead of guessed).
A container image shares the kernel of its host, so the checks do not apply to it (`target.image`).
The end-to-end goldens leave the results of these checks out: a container's parameters are those of the machine
that runs Docker, which differ between a laptop and a CI runner; the rule tests and the collector tests (with
the `sysctl.d` files of Ubuntu, Rocky Linux, CentOS and Amazon Linux) cover them.

## Amendment: revision 3 (2026-11-08, issue #212, approved by the owner)

`essentials` revision 3 adds `ES-23` (a host firewall is enabled) and `ES-24` (security updates are installed automatically): 24
controls. Both read configuration files with two small collectors, `firewall` (ufw.conf) and `updates` (APT::Periodic,
dnf-automatic, yum-cron), plus the unit and package facts that exist. They do not apply to an image (`target.image`) or to a
target without systemd, and they never read a command.

- **ES-23** is two checks. `firewall.enabled` passes when ufw is on (`ENABLED=yes` and its unit enabled: installing ufw enables the
  unit and leaves it off, which is what a real Ubuntu does), or firewalld, nftables, netfilter-persistent or an iptables service is
  enabled; it fails when none is. `firewall.review-rules` is a manual check that applies only when the sole firewall is an nftables or
  iptables service: a service that starts says nothing about its rules, and hostlint does not read them, so the control is
  `MANUAL` there instead of a guessed `PASS`.
- **ES-24** `updates.security-automatic`: Debian and Ubuntu need unattended-upgrades installed, `Unattended-Upgrade` and
  `Update-Package-Lists` not 0, `APT::Periodic::Enable` not 0 (container images set it to 0) and the apt-daily and apt-daily-upgrade
  timers enabled; RHEL and its relatives need dnf-automatic's install timer enabled, or its timer with `apply_updates = yes`, or
  yum-cron enabled with `apply_updates = yes`. What may be installed (the origins, `upgrade_type`) is not read (since #579 it
  is: a host where the configuration makes it certain that nothing is installed fails).
- Not added: auditd and persistent-journal checks (a legitimate "no" is too common for a default `FAIL`).
- The e2e goldens leave the results of these controls out for containers, like the kernel's.

## Amendment: revision 4 (2026-11-11, decided by the maintainer: the owner asked for choices like this to be made without asking)

`essentials` revision 4 adds `ES-25` (mandatory access control is on): 25 controls. One check, `mac.enabled`, over a small collector
`mac` (`/etc/selinux/config`) and the package and unit facts that exist. It passes when SELinux is set to `enforcing` in its
configuration, or the `apparmor` package is installed and its unit is enabled (what Ubuntu and Debian do by default); `permissive`,
`disabled` and no mandatory access control at all fail. It reads what the next boot does, not the running kernel (a kernel started
without the module, or `setenforce 0` since boot, is not seen), and it says so. It does not apply to an image or to a target without systemd.

- The configuration files of Rocky Linux 9, AlmaLinux 9, CentOS 7 and Amazon Linux 2023 are real (taken from their `selinux-policy`
  packages): the first three ship `enforcing`, and Amazon Linux 2023 ships `permissive`, so a stock Amazon Linux 2023 fails this
  control, which is what the control is for.
- Like every revision that adds a control, it changes the revision, so a waiver of an `essentials` control (which names the revision it
  was written for) stops applying until it is written again for revision 4 (the scan says which).

## Amendment: revision 5 (2026-11-12, decided by the maintainer)

`essentials` revision 5 maps a check written by a contributor (#259, thank you), `ssh.login-grace-time`, into `ES-04`, which is now "SSH limits
attempts, time and features". The check passes when `LoginGraceTime` is between 1 and 60 seconds (a parameter); the OpenSSH default of 120 and 0
(no limit) fail. `ES-04` already failed on a stock OpenSSH (`MaxAuthTries` defaults to 6, the profile asks for 4), so a stock host fails as before; a host that
was hardened for `MaxAuthTries` and `X11Forwarding` passed before and now also needs `LoginGraceTime 60` (the end-to-end hardening script sets it). The revision changes, so waivers of `essentials` controls have to be written again for revision 5. A value with a unit
(`1m`) read from the files of a mounted root is `ERROR`, not a guess (a live host prints seconds).

## Amendment: revision 6 (2026-11-12, decided by the maintainer)

`essentials` revision 6 adds two controls, 27 in all, each over one new check that needs no new collector:

- `ES-26` (no account has an empty password): `accounts.no-empty-passwords` lists the accounts whose `/etc/shadow` password field is empty
  (the `shadow` facts already know the state "empty"; locked accounts are not listed). A stock container image or host passes unless a
  distribution ships an account with an empty password.
- `ES-27` (printing and network discovery are off unless needed): `services.no-print-discovery` lists the ways CUPS (`cups`, `cups-browsed`)
  and Avahi (`avahi-daemon`) are started, by service name like the other service checks. A server rarely needs either, and flaws in `cups-browsed`
  and Avahi have been exploited from the network. A desktop or a print server waives the control with its reason.

Like every revision that adds controls, it changes the revision, so waivers of `essentials` controls have to be written again for revision 6
(the scan says which). Both checks apply to a container image too: the shadow file and the started services are in the image.

## Amendment: revision 7 (2026-11-12, decided by the maintainer)

`essentials` revision 7 adds two controls over two new SSH checks, 29 in all; neither needs a new collector (the `sshd` facts hold every keyword):

- `ES-28` (SSH offers no broken ciphers, MACs or key exchanges): `ssh.weak-algorithms` fails when the effective `Ciphers`, `MACs` or `KexAlgorithms`
  list includes 3des-cbc, blowfish-cbc, cast128-cbc, the arcfour family, hmac-md5, hmac-md5-96, hmac-sha1-96, umac-64 (and their `-etm` forms; umac-64 is not listed any more, see the amendment of 2026-12-25 on it),
  diffie-hellman-group1-sha1 or gss-group1-sha1. Only clearly broken names are listed (hmac-sha1 and the CBC modes of AES are left to the reader's
  policy). On a live host the lists come from `sshd -T`, so a stock CentOS/RHEL 7 (OpenSSH 7.4, whose defaults include 3des-cbc) fails; modern
  distributions pass. Without `sshd -T` an unset list is unknown (`ERROR`), and a list that starts with `-` is not judged (see the amendment of 2026-12-25 on lists that change the defaults).
- `ES-29` (SSH logs who logs in): `ssh.log-level` requires `LogLevel` INFO or VERBOSE (any case); QUIET, FATAL, ERROR and the DEBUG levels fail.

The revision changes, so waivers of `essentials` controls have to be written again for revision 7 (the scan says which). The end-to-end hardening
script sets modern lists so that the hardened hosts keep passing.


## Amendment: kernel parameters that the boot tools do not agree on (2026-12-23, issues #492, #501, #511, decided by the maintainer)

This replaces "in the order systemd-sysctl applies them" and "`/etc/sysctl.conf` last" of revision 2. On a mounted root the collector works
the files out as systemd-sysctl and as procps's `sysctl --system` apply them, and a parameter on which the two disagree is not determined
(`ERROR`, never a guessed PASS). They differ on hidden files, on some `-key` lines and wildcards, and on `/etc/sysctl.conf`: procps
reads it last, systemd-sysctl only as a link in sysctl.d, in the place of the link's name. Only in Enterprise Linux 7 does systemd-sysctl
read it itself, last. The supported distributions all run systemd-sysctl at boot, but which tool applied the files last is not in the files.

## Amendment: ICMP redirects of each interface (2026-12-24, decided by the maintainer)

`sysctl.icmp-redirects` looked at `all` and `default` only, and passed hosts whose interfaces still accepted and sent redirects: `default`
does not reach an interface that has an address, and the kernel sends redirects when `all` **or** the interface is on, and accepts them so
too on an interface that does not forward (on one that does, when both are). So the fixed list of parameters is not all that the collector
reads any more: on a running host it lists `/proc/sys/net/ipv4/conf` (the names come from the kernel, never from a rule or a file; at most
4,096) and works out for each interface what the kernel does. On a mounted root a line that turns redirects on for an interface by name
fails, and one that does so with a wildcard is not determined.

- The loopback interface is left out: no redirect of a network arrives there, and it keeps the kernel's 1 on every host, because it has its
  address before any file is applied. No other interface is: a bridge or a container's interface routes packets like any other, and those
  made after `default` is 0 start from 0, so a hardened container host has none to list.
- The checks of `rp_filter` (the higher of the two counts), `accept_source_route` (both must be on) and `log_martians` (either) need no such
  list: with the value they ask of `all`, no interface can be weaker. (Replaced by the next amendment.)
- The check's version changes, not the profile's revision: the mapping is the same, and so the waivers of `essentials` controls stay.

## Amendment: rp_filter, log_martians and accept_source_route of each interface (2026-12-24, decided by the maintainer)

This replaces the bullet on these three above. A right `all` does cover every interface, but a wrong one does not make the interfaces wrong:
distributions (systemd's 50-default.conf) set `default` and a wildcard and leave `all` at 0, and such a host failed although every interface
filtered (#594). So the three checks pass when `all` has the wanted value, or else when every interface but the loopback one does.

- `default` counts as an interface: one that is added later starts with its value. A host whose interfaces are right today and whose
  `default` is not fails.
- On a mounted root the interfaces are not known. With a wrong `all`, a line that names an interface with the wrong value fails, and so does
  a `default` that is wrong or not set. Where `default` or a wildcard has the wanted value the check is not determined: an interface that has
  an address before the files are applied keeps its own, and not every tool applies wildcards.
- The combinations were measured on a kernel 7.2 (dropped, logged and accepted packets), not only read in its documentation.
- The versions of the checks change, not the profile's revision, as above.

## Amendment: a firewall that filters nothing, and the running kernel (2026-12-25, issue #586, decided by the maintainer)

Two checks passed where nothing was protected. The mapping is the same, so the revision is not changed; the versions of the checks are.

- **ES-23** `firewall.enabled` also asks what the firewall does with traffic that its configuration does not name. ufw whose
  `DEFAULT_INPUT_POLICY` is `ACCEPT`, or nothing that ufw can use, fails; with deny rules of its own `firewall.review-rules` asks for a review. firewalld fails when
  its default zone, or a zone for `0.0.0.0/0` or `::/0`, has the target `ACCEPT`; an interface in such a zone asks for a review, unless it is a bridge that a container
  engine or libvirt makes, for which the zone `trusted` is the documented place. Not read: services, ports, rich rules and policies of
  firewalld, and the zone of a NetworkManager connection (its files hold secrets and are on the denylist). The checks say so.
- **ES-25** `mac.enabled` reads the running kernel of a live host too: what is configured has to be in it and on, and SELinux must not be
  permissive at the moment. A container on a kernel with neither fails, as does a host started with `apparmor=0`. A container on a kernel with SELinux whose
  own AppArmor is configured fails as well: its runtime may confine it, which is for a waiver with its reason. A mounted root is
  judged by its configuration, as before.

## Amendment: umac-64 is not a broken algorithm (2026-12-25, issue #685, decided by the maintainer)

`ssh.weak-algorithms` does not list `umac-64` (and its `-etm` form) any more. Revision 7 says that only clearly broken names are listed and that modern
distributions pass. Neither was so: the default `MACs` of OpenSSH, up to 10.2 at least, have `umac-64`, and an untouched sshd of Ubuntu 22.04, 24.04 and 26.04 and of Debian 12
and 13 failed. Its tag is short (64 bits), but no practical attack on it in SSH is known to us. A site that wants longer tags only sets `MACs` itself; the check does not ask for it.

- The other names stay. With the default configuration of every supported distribution only CentOS 7 fails (3des-cbc, blowfish-cbc, cast128-cbc and
  diffie-hellman-group1-sha1 are in the defaults of its OpenSSH 7.4). The policy of the RHEL family from 8 on leaves out all of them, and umac-64 too.
- The end-to-end tests scan the default sshd of every distribution now. No image had one: the stock ones have no sshd, and the hardened ones set their own lists.
- The version of the check changes, not the profile's revision: the mapping is the same.

## Amendment: SSH lists that change the defaults, and Kerberos key exchanges (2026-12-25, issue #695, decided by the maintainer)

- A list that starts with `+`, `-` or `^` changes the defaults of the installed OpenSSH. Without `sshd -T` they are not known, so the server's list is not either:
  `ssh.weak-algorithms` is `ERROR`, as for an unset list, unless the list itself adds a broken name, which fails. Before, the check judged the names in the list only (and left out
  `-`), and passed `Ciphers +aes128-cbc` on a mounted CentOS 7, whose defaults have 3des-cbc. The defaults of a version are not guessed from its package: distributions change them.
- `sshd.config` does not have such a list, so that no check, also of a policy pack, takes it for what the server offers: the keyword is not determined there, and the list as it is set is in `sshd.algorithm_changes`.
- gss-group1-sha1 is never in `KexAlgorithms`. Its list is `GSSAPIKexAlgorithms`, and only counts when `GSSAPIKeyExchange` is `yes` (it is off by default everywhere). With both, the
  servers of Debian 12 and Rocky Linux 9 offer it to a client, and the check fails now.

## Amendment: the lockout next to ways in without a password (2026-12-25, issue #713, decided by the maintainer)

`accounts.lockout-threshold` asks what a wrong password does. authselect adds lines for smart cards (`pam_sss.so` with `try_cert_auth` or `require_cert_auth`), Kerberos tickets
(`pam_sss_gss.so`) and fingerprints (`pam_fprintd.so`), which no password makes succeed. A user who gets in with one of them has guessed nothing, so that case is left out; the case where the
line fails is judged. Before, such a host failed although its accounts lock.

- `with-smartcard-required` refuses every password of `sshd` with a `pam_deny` line and still counts the wrong ones. That passes; without the authfail or the preauth line it does not.
- `pam_u2f.so` is not among them: with `nouserok`, also in its own configuration file, it may let in users who have no key.

## Amendment: a firewall that is stopped (2026-12-25, issue #689, decided by the maintainer)

`firewall.enabled` said what starts at boot only, and passed after `systemctl stop firewalld`. On a running systemd `ES-23` reads whether the unit is active too. What that
says depends on the firewall (observed with systemd running on Debian 12 and 13, Ubuntu 22.04 to 26.04, Rocky Linux 9 and 10 and Amazon Linux 2023; the units of CentOS 7 have the same types):

- **firewalld** is a daemon and takes its rules away when it stops. Not active is off: `firewall.enabled` fails. Only with `CleanupOnExit=no` in firewalld.conf do its rules stay
  (`no` and `false`, in any case; it takes everything else as yes). Whether they are there is for a person then, as below.
- **ufw, nftables, netfilter-persistent and iptables** are units that load rules and stay active (exited). Not active is not the same as off: installing ufw and `ufw enable` load the rules
  and leave `ufw.service` inactive until the next boot, `nft -f` loads them without the unit, and stopping netfilter-persistent leaves them. `systemctl stop` of the others does take the rules
  away. Files do not tell the two apart, and asking the kernel for its rules can load a module, which changes the host (ADR 0004). So this is for a person: `firewall.review-rules`
  applies to ufw as well when its unit is not active, and says so for the others, for which it asked already. `systemctl start ufw` settles it.
- When systemd does not run (a container, a mounted root), only what starts at boot counts, as before. When it runs and does not answer, firewalld and ufw are an `ERROR`, not a guess.

## Amendment: /etc/selinux/config is read as libselinux reads it (2026-12-25, issue #712, decided by the maintainer)

`mac.enabled` read the file as a shell would, and passed in a mounted root where SELinux starts permissive. systemd loads the policy with libselinux
(`selinux_init_load_policy`), whose reading counts; other programs that source the file as a shell script (the relabelling ones) do not set the mode. Tried with the libselinux of
every supported distribution:

- The first line that starts with `SELINUX=` and `enforcing`, `permissive` or `disabled` counts, in any case, whatever follows. A line with quotes, a blank before the `=` or blanks at
  its start is skipped, not an error. When no line is left, SELinux starts permissive, so the check fails.
- Blanks after the `=` are skipped by libselinux 3.4 and later and that of Enterprise Linux 8, and make CentOS 7 and Ubuntu 22.04 skip the line. When that decides whether the
  mode is enforcing the check is `ERROR`: the version is not guessed, and one edit of the file settles it.
- The files that the packages of the distributions install keep their verdicts.

## Amendment: services and timers that are stopped (2026-12-26, issue #709, decided by the maintainer)

`services.time-sync` (`ES-18`), `updates.security-automatic` (`ES-24`) and the two checks of the audit rules (STIG) looked at what starts at boot only, and passed on a running host after
`systemctl stop`. The `services` facts have `inactive` now: the units that are enabled and that a running systemd does not have active, with their state (stopped, failed, or in a loop of
restarts). Observed with systemd running on Debian 12 and 13, Ubuntu 22.04 and 24.04, and Rocky Linux 9 and 10:

- **Time services** are daemons: stopped or failed is not in use, and the check fails when none runs. One that runs without being enabled still passes.
- **In a container** (LXC, systemd-nspawn, Podman, Docker, and WSL, which is one for systemd) the clock is the host's. systemd-timesyncd and most packages of chrony have a condition for that and are not started, and others fail
  without the capability to set it. That passes as before when one is enabled. One that could run and was stopped fails there too:
  chrony of Ubuntu 26.04 is skipped in containers and runs in WSL. A container of another kind, which leaves none of the files that tell (`/run/systemd/container`, `/run/.containerenv`,
  `/.dockerenv`), is taken for a host, so a time service that is skipped there fails: a known limit.
- **Timers** of updates start nothing while they are stopped, also after `systemctl enable` without `--now`. With yum-cron the same goes for its service, which only makes the file that the
  cron job looks for, and for crond.
- **auditd**: the rules can stay in the kernel when it stops, but what they record does not get to its log. So `audit.problem` says that it does not run, and the checks fail like
  they do when nothing starts it. The STIG's `auditctl -l` can still list the rules; that auditd runs is a control of its own there.
- A unit that waits for its turn while the system boots has a job in the queue of systemd. It is not stopped, and passes as before.
- `firewall.ufw-active` has `firewall.review-ufw-inactive` beside it for this (#711), and `services.unit-enabled` has `services.unit-active`: the STIG asks `systemctl` for both.
- A mounted root, a host with another init, and a container without systemd running keep their verdicts. When systemd runs and does not answer, the result is an `ERROR`, not a guess.

## Amendment: the file of ufw, and defaults that every kernel has (2026-12-26, issue #705, decided by the maintainer)

On a mounted root the `sysctl` collector (version 9) reads one more file and knows some of the kernel's defaults.

**ufw.** `ufw-init start` runs `sysctl -p` with the file that `IPT_SYSCTL` names in `/etc/default/ufw` (or ufw.conf), by default `/etc/ufw/sysctl.conf`. In Ubuntu 24.04 and
Debian 12 that file sets `log_martians` to 0, so a server with ufw and a `log_martians = 1` in sysctl.d passed `sysctl.log-martians` on a mounted root while its running kernel had 0.

- The file counts where ufw is on and starts at boot. When only ufw's file or only the others set a parameter, or both set it to the same value, that value counts.
- When the two disagree the parameter is not determined (`ERROR`). It is tempting to let ufw win: in a normal boot of both distributions its value was the one left. But
  `ufw.service` and `systemd-sysctl.service` have no order between them, and when loading the kernel modules took five seconds longer, systemd-sysctl came last and its value was left.
  So neither value is sure, and the same line in both files settles it.
- A line of sysctl.d that ufw overrides this way is in `saved_not_applied`, also on a running host.
- `net.ipv4.ip_forward` and `net.ipv4.conf.all.forwarding` are one parameter here too, and where ufw and sysctl.d disagree on it, `accept_redirects` of `all` is not determined either: the kernel
  sets it to 1 when forwarding is turned off.
- ufw counts as starting at boot by its unit, or by an enabled init script where there is no unit, as for the other services.
- What ufw sets is not known, and so the parameters are not, where `ufw.service` or a drop-in has a condition, an assertion, or a command that runs first and may stop it, or runs something else than `ufw-init`; and where
  `/etc/default/ufw` or `ufw.conf` has more than assignments (a command, an `if`, another file), which are shell code. No package of the supported distributions has any of these (issue #733).

**Defaults.** A parameter that no file sets was `ERROR` always. Eleven of `net.ipv4` now have the kernel's default, as a setting that is not explicit: `accept_source_route`, `log_martians`,
`rp_filter` and `send_redirects` of `all` and `default`, `accept_redirects` of `default`, `icmp_echo_ignore_broadcasts` and `icmp_ignore_bogus_error_responses`. The condition for the list is that the
source fixes the value, with no build option, boot parameter or other parameter that changes it, in every kernel that the supported distributions have: read in the kernels from 3.10 to 7.0 and in the
sources or patches of Enterprise Linux 7 to 10, Ubuntu, Debian and Amazon Linux. On a system that is not a supported one, or when a file could not be read, the defaults are not used.

- Left out, so still `ERROR` when no file sets them: `randomize_va_space`, `dmesg_restrict` and `tcp_syncookies` (build options), the `fs.protected_*` ones (a patch of Debian), `suid_dumpable`
  (apport sets it), `accept_redirects` of `all` (forwarding turns it off), forwarding itself, `kptr_restrict`, Yama's and the IPv6 ones.
- Not seen, for these as for what the files set: `sysctl.*=` on the kernel's command line, a kernel that the administrator built, and programs that write to `/proc/sys` on their own
  (tuned, a script of NetworkManager, rc.local). A scan of the running host sees the result of them all.

**Forwarding turned off** (2026-12-26, issue #733). The kernel sets `accept_redirects` of `all`, and no other parameter that the checks read, when forwarding changes: to 0 when it is turned on, to 1 when it is
turned off. So where the files turn forwarding on, set `accept_redirects` to 0 and turn forwarding off, by either of its names, `accept_redirects` of `all` is not determined (collector version 10). The
tools differ: systemd-sysctl writes the last value of each key only, and turns nothing off when both lines have the same name; procps's writes every line. A router that turns forwarding on, and a host that only
sets it to 0, keep their verdicts.

## Amendment: AppArmor without an enforced profile (2026-12-26, issue #710, decided by the maintainer)

`mac.enabled` (`ES-25` and the SELinux control of the RHEL 9 STIG) passed with AppArmor on and every profile disabled or in complain mode. It now asks for one profile or more that is enforced
(`mac.apparmor.enforcing`). Tried on the kernels of Ubuntu 22.04 and 24.04 and Debian 13 in virtual machines, which have 37, 18 and 7 enforced profiles as installed, children included.

- **Complain mode does not count.** It is what SELinux's permissive mode is, which fails already: it logs what would have been denied. Unconfined profiles, which newer releases ship by the dozen
  to name a program, deny nothing. Benchmarks that ask for *every* profile to be enforced are not followed: Debian 13 and Ubuntu ship some in complain mode.
- **One is enough**, as before for the unit: which services need a profile is not something that a scan can tell.
- **On a running host** the kernel's list of loaded profiles decides. Children of other profiles and the profiles of other namespaces (containers) are left out. Only root can read the list. Without
  root, in a container and on a mounted root, the files in `/etc/apparmor.d` tell what `apparmor.service` loads, read as `apparmor_parser` reads them (`disable`, `force-complain`, the flags of
  each profile, `Complain` in parser.conf, which counts with any value, `no` included). A file that the parser refuses still counts: only a parser could tell, and the description says so.
  So without root, profiles that were unloaded by hand since boot (`aa-teardown`) are not seen.
- **When the files have none enforced** it is a `FAIL` on a mounted root and in a container, but an `ERROR` where snapd, a container engine, libvirt or LXC is installed, which load profiles from
  elsewhere. On a running host without root it is an `ERROR`: the kernel may have others.
- **In a container** the check says what it said before when a profile of its files is enforced. `apparmor.service` loads none in Docker or Podman, whose engine confines the container as a whole.

## Amendment: PAM modules that are not installed, and other rare results (2026-12-26, issue #697, decided by the maintainer)

The checks of the umask, su, the lockout, new passwords and the root login of vsftpd evaluate the stacks as libpam does, and took some results of modules for a success. A control such as
`[success=ok default=1]` tells them apart, so a rule was skipped and the check passed. Tried with calls of libpam on CentOS 7, Rocky Linux 9, Debian 12 and Ubuntu 26.04:

- **A module that is not installed** gives `module_unknown`, also behind a `-`. `requisite pam_cap.so` between pam_unix and the `authfail` line, without libpam-cap, ends the stack before the failure
  is counted; an installed pam_cap gives a success or `ignore`. A module counts as not installed only when the directory of the modules is there (it has `pam_permit.so`): a mounted root or an image can be without it.
  A module with a path of its own is taken to be there. libpam of Debian and Ubuntu looks in `/lib/security` after its own directory (tried), so a module there is installed.
  So is a link that leads nowhere: what it leads to, such as a vendor's module in `/opt`, may be on a file system that is not mounted.
- **A type of rules that a module has no function for** gives the same: pam_rootok for sessions, pam_shells for passwords. The list is from the names in the installed modules.
- **Sessions**: `pam_limits.so conf=`, `pam_env.so conffile=`, `pam_loginuid.so require_auditd` and `pam_namespace.so require_selinux` fail or are ignored without the file, auditd or SELinux. Both results are tried;
  where the umask depends on them, the check is an `ERROR`. The other modules that let a login pass can fail on a broken system too, which is not tried.
- `pam_localuser.so` in the lockout check stays a success: accounts that are not in /etc/passwd are left to their directory, as the check says.

## Amendment: security keys, the users of a directory, and the boot menu (2026-12-26, issue #723, decided by the maintainer)

**Security keys in the lockout check.** This replaces "`pam_u2f.so` is not among them" of the amendment for issue #713. `sufficient pam_u2f.so cue`, which authselect writes for `with-pam-u2f`, is a way in without
a password like the others: tried with pam_u2f 1.4.0 without a key, it fails, and wrong passwords are counted. It is left out, unless the line may let in users who have no key: `nouserok` (a success to
versions before 1.3.1, `ignore` since) or `alwaysok`, as an argument or in the file that the module reads (`conf=`, or `/etc/security/pam_u2f.conf` when the installed module has that name in it). The
reason names the line then. The version is not looked at, so a newer one with `nouserok` on a `sufficient` line fails too; without it the line does the same there.

**su and other modules for passwords.** `accounts.su-restricted` took each module that asks for a password for one that asks for the password of the target. `pam_sss.so`, with `try_cert_auth` or without, and the modules
of LDAP, Kerberos and Winbind can let in with something else (a smart card) or not know the target at all: root is not in the directory. Where a line that skips pam_wheel depends on their result, both results are tried, and
the check is an `ERROR` when they do not agree. The stacks of authselect and the stock ones keep their verdicts.

**The boot menu in `mac.enabled`.** A mounted root whose file says `SELINUX=enforcing` passed with `enforcing=0` in its boot entries, which counts more than the file. The entries are read with the reader of the
`boot` facts: `selinux=0` (the last one with a number, as the kernel takes it) and `enforcing=0` (the first one, as libselinux takes it, for which what is no number is 0) in any entry fail.

- An entry that cannot be read, a variable of GRUB that is not known or a unified kernel image is an `ERROR`.
- Without a boot menu, which is what a root has when its `/boot` is another file system that is not mounted, the file alone decides, as before. An `ERROR` there would be one for most mounted servers. The
  description says so.
- A running host is not changed: its kernel says whether SELinux is enforcing.
- Not judged: `lsm=` and `security=`, which can leave SELinux out, and `apparmor=0` in the boot menu of Debian and Ubuntu.

## Amendment: `lsm=`, `security=` and AppArmor in the boot menu (2026-12-31, issue #804, decided by the maintainer)

This replaces "Not judged: `lsm=` and `security=` …" above. In a mounted root, `mac.enabled` passed when an entry of the boot menu starts the kernel without SELinux or AppArmor. The entries are now read for both as Linux reads them
(`security/security.c`, and `lsm_init.c` since 6.19; the parameters in the `lsm.c` of AppArmor and the `hooks.c` of SELinux):

- The last `lsm=` is the list of the modules that start. A name is compared as it is, blanks and capitals too, and an empty list has none. Without the module it is off.
- `security=` counts only without `lsm=`: the last one turns off SELinux, AppArmor, Smack and TOMOYO but the one that it names, so any other name, and an empty one, turns off both.
- `apparmor=0`, the same as `apparmor.enabled=0`, and `selinux=0` turn a module off that a list names; `apparmor=1` does not turn one on that no list names. `apparmor.mode=complain` makes all profiles only log.
- Without `lsm=` and `security=` the kernel has its own list, `CONFIG_LSM`, which /boot/config-VERSION or /lib/modules/VERSION/config has. Ubuntu's has no SELinux, so `SELINUX=enforcing` alone does nothing there. A kernel before 5.1 has
  `CONFIG_DEFAULT_SECURITY` in its place and does not know `lsm=`. An entry without such a file, as a rescue kernel, is judged by those of the other kernels in /boot, and where there is none the kernel is taken to start the module.
- The same file says whether the kernel has the module at all, knows `selinux=` (Debian's does not, so `selinux=0` does nothing there), has it off until an argument turns it on (before 5.1), or has arguments of its own about it
  (`CONFIG_CMDLINE`: an `ERROR`, as architectures differ in how they put them together).
- Linux starts only the first of SELinux, AppArmor and Smack in the list; one with patches for stacking may start more. When another one that is not turned off is before the module the result is an `ERROR`: `lsm=apparmor,selinux`, and SELinux on Debian without `security=selinux`.
- `bootconfig`, with which the initramfs can have more arguments, is an `ERROR` unless the entry turns the module off itself.

Not changed: a running host, which is asked for the state of its kernel; a root without a boot menu, where the files alone decide; and /etc/default/grub and /etc/kernel/cmdline, which say nothing until a menu is made of them.

## Amendment: other boot menus, and kernels without one (2026-12-31, issue #830, decided by the maintainer)

- A root without a boot menu is still judged by its files alone, with one exception: when /boot has the configuration of a kernel that was built to start without the module (`CONFIG_LSM`), an argument has to ask for it, and nobody knows whether one does. That is an `ERROR`.
  The kernels of Raspberry Pi OS are such, and their arguments are in a partition of their own. Those that a distribution configures to start the module, and an empty /boot, change nothing.
- Read now: the `cmdline.txt` of a Raspberry Pi, `/boot/extlinux/extlinux.conf`, the entries of systemd-boot as the kernel gets them (no `;`, `#` or `'` as in GRUB), the kernels that Xen starts (`module2`), and `systemd.mask=apparmor.service`.
- An `ERROR` where a menu is there and its arguments are not: a `config.txt` that can name another `cmdline.txt`, a variable of a `grubenv` that is a link to nowhere (the EFI system partition is not mounted), a `source` or `configfile` with a file that vmsctl does not
  find (one that it finds is read too), a `load_env -f` with a file of its own, and a kernel among the programs of the firmware. The files that the grub.cfg of a distribution reads are no such ones.
- "One entry is enough to fail" fits `mac.enabled` and not the question whether SELinux enforces at all: `accounts.faillock-directory-label` applies when one entry or more starts it enforcing (`enforcing_at_boot`).
- `SELINUX=permissive` passes when each entry has `enforcing=1`, which counts more than the file.
