# 0008. Package, service and socket facts

- Status: Accepted; amended below (apk and several package databases, start options, listening services, OpenRC, what init starts itself, removed packages, servers of scripts with another name, programs of inetd entries, ports of log servers and containers, SSH defaults)
- Date: 2026-11-03

## Context

The KISA services controls (U-34–U-63) ask whether legacy services — telnet, r-services, finger,
tftp, NFS, NIS, SNMP and more — are installed, set to start, or running. Issue #6 adds the facts
behind them. Three constraints shape how:

- **Observation only** (ADR 0004). We measured `rpm -qa` as root: on Rocky Linux 9 it rewrites
  `rpmdb.sqlite-shm` (SQLite readers update the shared index), and on CentOS 7 it rewrites the
  Berkeley DB environment files `__db.00*`. Running rpm changes the host.
- **Golden images** (`--root`) are a first-class target, where nothing runs and no command may
  be run.
- **No false PASS** (ADR 0006). A service that is not enabled can still run (`systemctl start`,
  a unit pulled in by another), and a port number alone proves nothing: RPC services get theirs
  from rpcbind, and a daemon can listen anywhere.

## Decision

- **Packages** come from the package database files, never from running the package manager.
  dpkg: `/var/lib/dpkg/status` plus the journal in `/var/lib/dpkg/updates`, applied in order as
  dpkg does; every state other than `not-installed` and `config-files` counts as installed.
  rpm's SQLite database (EL9 and later) is read directly with a small read-only parser of the
  SQLite file format and rpm headers. The Berkeley DB hash file of EL7 and EL8 is read the same
  way (hash version 9, little-endian; key = package number, value = the header, in overflow pages
  when large). A format that is not read (SUSE's ndb) makes the `packages` collector fail, so
  checks that read it are ERROR instead of seeing an empty list.
  The Berkeley DB reader checks the whole file (every page is a known kind, every overflow
  page belongs to a package, rpm's counter is present), so a damaged file is an error and never a
  short list. Pages that rpm holds in its shared cache during a transaction are not in the file;
  a scan during an rpm transaction can therefore see the list from before it.
- **Services** are read from the files that decide them, the same way live and under `--root`:
  systemd units on the unit search path (enabled through `.wants`, `.requires` and `.upholds`
  links; masked through `/dev/null` links or empty files; aliases; template instances; the
  program of `ExecStart=`), SysV init scripts with their boot runlevel links, the active lines
  of `inetd.conf` and `/etc/inetd.d`, and xinetd services with their `disable` setting and the
  `defaults` section's lists.
- On a live target where systemd runs (`/run/systemd/system` exists), `services.active` lists
  the units systemd reports active, from `systemctl list-units` (a read-only query). Without
  systemd nothing is active; when systemd runs but cannot be asked, the field is unknown.
- A built-in **`target`** variable says whether the target is live. Checks that need live facts
  write `!target.live || <live condition>`, so under `--root` they are decided from the files
  instead of ERROR, and on a live host the live facts are required.
- **Sockets** (`sockets.listening`: listening TCP and unconnected UDP sockets, with a loopback
  flag) come from `/proc/net`, on live targets only. The collector refuses to report when
  hostlint runs in a different network namespace from process 1, whose sockets it would not
  see, and is incomplete when it cannot tell (not root). Which process owns a socket is not
  recorded yet: without root that mapping is partial, and a partial mapping must not let a check
  pass.
- Checks decide whether a service is present or enabled from several signals (unit, init script,
  inetd/xinetd entry, package, socket) and never from one negative signal alone.

## Consequences

- Package checks are ERROR on EL7 and EL8 until a Berkeley DB reader lands; service checks,
  which do not depend on packages alone, work everywhere.
- Image and host scans agree on what is enabled, because both read the same files.
- Known gaps, documented on the facts: units started only through `Wants=`/`Requires=` in other
  unit files or drop-ins, and units that presets enable on an image's first boot, do not show as
  enabled. On a live host, `services.active` shows them if they run.
- `/proc/net/tcp` lists every connection; on hosts with more than about 100,000 connections it
  exceeds the file read limit and the collector fails (ERROR) rather than reading part of it.

## Alternatives considered

- **Running `rpm -qa`** — simplest and complete, but it writes to the rpm database on EL7 and EL9.
- **`systemctl list-unit-files` for enablement on live hosts** — systemd's own answer, including
  drop-ins and generators, but it would make an image and the host built from it disagree, and
  it is unavailable under `--root`. The live active state covers what the files miss.
- **Socket owners from `/proc/<pid>/fd`** — catches daemons on unusual ports, but without root
  only some processes can be inspected; it can follow once facts can be partly incomplete.

## Amendment: apk, and several databases (2026-12-24, issue #165)

- **apk** (Alpine): `/lib/apk/db/installed`, or `/usr/lib/apk/db/installed`, the same file where `/usr` is merged. The
  text format is the same in apk-tools 2 and 3. The reader is as strict as apk's own: a line that is not a field, a
  package without a name or a version, two packages run together, or a last package without the empty line that apk
  writes after it (a truncated file) is an error, never a shorter list. A file cut exactly between two packages cannot be
  told from a shorter list, as with dpkg.
- **A database that lists nothing is not the system's.** The dpkg packages of Alpine and of EPEL install an empty
  `/var/lib/dpkg/status`, and reading it first gave a complete, empty list: every "is not installed" check passed. An
  empty database is passed over for the next kind (apk, dpkg, rpm, in that order), and when there is no other the
  collector fails.
- **Two databases that both list packages** make the facts incomplete, so that a check reading them is `ERROR` rather
  than decided from one list while the other has the package. So does a second database that cannot be read or that has
  changes not yet written to its file: what it lists is not known. (Debian's rpm keeps its database in the home directory
  of the user, not in `/var/lib/rpm`, so having the rpm tool does not make a second one.)
- `packages.absent` and `packages.installed` stay `NOT_APPLICABLE` on Alpine. Only a built-in profile sets their package,
  and the one that does names packages of Ubuntu: "telnetd is not installed" would pass on Alpine, where telnetd comes
  in `busybox-extras`.

## Amendment: what a unit starts, and the options of the SSH server (2026-12-24, decided by the maintainer)

A unit's program was read from its own file only, and the start options of a server were not read
at all. So a drop-in could make any unit start telnet unseen, and sshd with
`-o PermitRootLogin=yes` in `/etc/default/ssh` passed the check of `sshd_config`.

- The command line of a unit is read as systemd reads it: the unit file on the whole search path
  with its drop-ins, specifiers, and the variables of `Environment=`, `EnvironmentFile=` and
  `DefaultEnvironment=`. We compared this reader with systemd 249 and 257 on about 340 units. What
  the files do not tell (a variable that systemd sets for each start, an environment file that
  cannot be read) is kept as not known. `services.started` uses it for the program. The same reader is meant
  for other services with options that matter, such as `snmpd -c`.
- Only the variables that a command line uses are looked up. Environment files and command lines
  can hold secrets, so facts, evidence and reasons carry a setting that is known (`-o` with a
  keyword and its value) and the file and line of anything else, never its text.
- `sshd.config` is the configuration of the servers that the target starts: enabled or active
  units, init scripts, inetd and xinetd, also when they start sshd by a link or a copy with another
  name. Options win over the file, the file is that of `-f`, and
  Match blocks win over options, as in sshd. The options are not given to `sshd -T`, whose
  arguments stay fixed (ADR 0004); it tells the defaults.
- `sshd -T` refuses to print for a server that is not started: one with a socket has no `/run/sshd`
  until somebody connects (Ubuntu 22.10 and later), one that never ran has no host keys. vmsctl does not make
  them; it asks `sshd -G` (OpenSSH 9.3 and later), which prints the same without them. An older sshd
  leaves the defaults unknown (but see the amendment of issue #752), and the reason of the check says so (`Facts.Absent`).
- `other_ssh.servers` are the other SSH servers that the target starts (dropbear, tinysshd, ...), found by service name
  and program in units, init scripts, inetd and xinetd. Only `ssh.review-other-server` uses it: the
  SSH controls are MANUAL and name the server. An installed server that nothing starts does not count. On a live
  target without any known server, a listener on TCP port 22 counts, since something accepts logins there; on
  another port it is not seen. A collector of its own: a broken `sshd_config` does not hide the other server.
- Several servers have one `sshd.config`. A keyword that they do not agree on is not determined, so
  its checks are ERROR and say where it is set (and to what, only for keywords that cannot hold a
  secret). An option that vmsctl does not know, a file that cannot
  be read and a wrapper around sshd make the facts partial: a check on them cannot pass.
- A unit that is neither enabled nor active does not count, unless nothing starts a server; then
  the distribution's own unit does.
- `/proc/<pid>/cmdline` stays on the denylist, because command lines hold secrets. So a server that
  is started by hand, by a user's script or as a container's command is not seen. Nor are the
  variables that `systemctl set-environment` gives to systemd itself. These are known gaps,
  documented on the fact.
- An init script counts with the options file of Debian's or Red Hat's script. When the script gives
  sshd options of its own, or the file is more than a plain assignment, they are not known.

Alternative considered: `systemctl show -p ExecStart` gives the command line that systemd loaded, but
with the variables not filled in, only on a live host, and with arguments that can hold secrets.

## Amendment: services that only their port tells (2026-12-24, issue #583)

telnetd started by hand, from `rc.local` or by cron has no unit, script or inetd entry, so "telnet is not started" passed
while port 23 answered. The first decision was to combine signals in the checks and to leave the owner of a socket out.
Now `services.started` itself has these services, with the kind `listening`, so every check that reads it sees them.

- A listener counts on a fixed list of ports: FTP 21, telnet 23, TFTP 69, finger 79, SNMP 161, rexec, rlogin and rsh 512 to
  514, talk 517 and 518, echo 7, discard 9, daytime 13 and chargen 19. rpcbind (111) is not there: no check wants it off, and
  the legacy RPC services get their ports from it.
- **Any program on the port counts**, because busybox, socat or a container's proxy can serve telnet as well as telnetd. The
  entry names the program, so that a reader can tell, and waive the check if it is another service. Three programs
  are known to be one, when their file is root's: rsyslogd and syslog-ng, which receive logs on tcp 514, and sshd.
- **On the loopback interface another program than the service's own does not count.** Such a listener is not reachable
  from the network, and any user's program may be behind a tunnel or a test there. The service's own program does count,
  as a unit that starts it does, whatever address it listens on.
- A listener is left out when a unit, script or inetd entry already starts the service, unless its owner is seen and is
  neither the service's own program nor systemd or inetd.
- The owner comes from `/proc/<pid>/fd` and `/proc/<pid>/exe`, which are read only when one of these ports has a listener.
  Without root the owner is not seen, and the entry has no program and counts on every address, so a log server on tcp 514 has to be scanned as root.
- When the sockets of a running host cannot be read (another network namespace, no `/proc/net`), `services.started` is
  partial, so that these checks cannot pass. Without root vmsctl cannot compare its namespace with that of process 1; it
  then uses the sockets that it sees, because it is almost always the same one and every service check would be `ERROR` otherwise.
- An image or a mounted root has no sockets. The checks then say what is set up to start, as before.
- snmpd and vsftpd that listen without a unit have options that are not known (`/proc/<pid>/cmdline` stays on the denylist),
  so the checks of their configuration cannot pass.

Still not seen: a server that is started by hand on another port; one that is reached only through address translation, with
no socket on the host (a Kubernetes `hostPort`); and that an enabled server which was stopped now runs by hand with other
options.

## Amendment: OpenRC (2026-12-24, issue #592)

`/etc/runlevels` was not read, so snmpd or nfs that starts on every boot of an Alpine system passed as not started. Now
`services.started` has these services with the kind `openrc`, and `services.sysv` says that their scripts are enabled. The
rules below are those of OpenRC 0.62; we compared the list with `/run/openrc/started` after a boot with the init of BusyBox.

- The runlevels of a boot are sysinit, boot, and those that `/etc/inittab` enters (with sysvinit, for its default runlevel), or for
  openrc-init the one of `/etc/rc.conf`; when these name none, `default`. A directory in a runlevel stacks the runlevel of that name.
- **The name of an entry counts**, not what it links to. There has to be an executable script of that name in
  `/usr/local/etc/init.d` or `/etc/init.d` (or where the entry links to); OpenRC skips links to nothing and names that end in `.sh`.
- The program of a service comes from the text of its script: one that a check wants off, wherever the script names it, or else
  `command=` or what `start-stop-daemon` starts. When `command=` is computed, the services are incomplete and the checks that a
  service is off `ERROR`. Of the 779 scripts that packages of Alpine 3.22 have, that is one (`ly`).
- On a running system the services in `/run/openrc/started`, `starting` and `inactive` count too.
- When systemd starts the target, `/etc/runlevels` does not count: Debian can have both installed. The link `/sbin/init`
  tells, and on a running system `/run/systemd/system`. When neither tells, the runlevels count.
- **The options of snmpd, vsftpd and sshd** are known for the unchanged scripts of Alpine (by their checksum), with `/etc/rc.conf`,
  `/etc/rc.conf.d` and `/etc/conf.d` when these only set variables to plain values that the script takes. These files are shell code: anything else (another script, a
  function, a variable that openrc-run itself uses, a file for one runlevel) makes the options not known, and the
  checks of the configuration `ERROR`.

Not seen without a running system: a runlevel that the boot loader names, and the services that OpenRC starts for a user. (A
service that another one needs or wants, and what `/etc/inittab` starts itself, are seen since issue #623, below.)

## Amendment: servers behind a shell, and init scripts beside units (2026-12-24, issue #608)

The program of a unit was the first word of its first `ExecStart=`. So `ExecStart=/bin/sh -c 'exec /usr/sbin/in.telnetd'` in a
unit with another name passed "telnet is not started" for an image and with `--root`, and so did a second command, or one of
`ExecStartPre=`. An enabled init script did not count beside a unit file with its name, also where nothing reads units.

- For each started unit the commands of `ExecStart=`, `ExecStartPre=` and `ExecStartPost=` are followed through shells (`sh -c`, with
  the variables of the unit and those that the text sets), programs that run another one (`env`, `nohup`, `su`, `timeout`, `ip netns
  exec`, BusyBox and others), and scripts. **Only servers that a check wants off are looked for** (telnetd, snmpd, rpc.nfsd and the
  others of `rules/services/no-*.yaml`), so the entries of ordinary units stay as they were. One more entry of `services.started` has
  each server; for `sh -c` it has the program instead of the shell.
- A server counts where a command runs it, or where another program has its full path as an argument (`socat ... EXEC:/usr/sbin/in.telnetd`).
  A command that only tests, prints or stops it (`[ -x`, `echo`, `pkill`) does not count, nor does its name as an argument.
- **When the program that a command runs cannot be told, `services.started` is partial**, so the checks that a service is off
  `ERROR`: `sh -c "exec $CMD"` with a variable that only the running service has, or the output of a command. A variable that nothing
  sets is empty, as for the shell. Arguments that are not known do not matter. It is partial also beside a server that is found:
  the check of that server fails, and the others cannot tell.
- Of two values that a variable can have (`[ -x a ] && D=a`), a server or one that is not known counts, not the harmless one.
  We read the 1602 units and 1122 init scripts of 1396 packages of Debian 12, and the units of the distributions that we support: no unit has
  a server that it does not run, and only templates without an instance (`vpnc@.service`) have a program that is not known.
- What a script runs through a variable that is not known is not reported: only what its text names is. A script can put a
  name together in any way, and most scripts have a command like that. The same holds for init scripts, and for files that the shell reads (`. file`).
  A file that a shell is told to run or read (`sh file`) makes the list partial when it cannot be read or is longer than 256 KiB.
- Links are followed to a server under another name. A script that runs itself (`$0 stop`) is read once for each first argument, and
  the work on one command line is bounded: beyond that its program is not known.
- An init script counts beside a unit with its name unless systemd starts the target. `/sbin/init` tells, and on a running system
  `/run/systemd/system`. Without an init (a container's image) systemd is assumed, as before: nothing starts services there.
  Units count in any case.

Not seen: a server under another name that is no link to it, one that a compiled program starts by itself, and the init that the
boot loader names.

## Amendment: what OpenRC and init start besides the runlevels (2026-12-25, issue #623)

A server that is in no runlevel can start at every boot in two more ways, and passed for an image and with `--root`.

**A service of OpenRC that another one needs or wants.** We booted Alpine 3.22 (OpenRC 0.62) with services for each case:

- `need` and `want` in `depend()` start the service, and so do `rc_need` and `rc_want` in `/etc/conf.d/<service>`, and `rc_<service>_need` in
  `/etc/rc.conf`. `use`, `after` and `before` start nothing. `rc_need="!net"` takes a need of the script back.
- A name that a service provides (`provide portmap`) is that service. With several providers it is the one in a runlevel, or else the first by name.
- A script counts when it is one of OpenRC (`openrc-run`), or has an LSB header, which the OpenRC of Debian reads (`Required-Start:`).
- `depend()` is shell code, read by the reader of issue #608. A need behind a condition counts, and so does every value that the script gives to a
  variable, because its functions can run in any order. Of the 775 scripts of OpenRC in the packages of Alpine 3.22, 762 have the same needs and
  provided names as OpenRC's own `gendepends.sh` prints; the others have more, for a condition that is false on that system.
- **A need that cannot be told** (the output of a command, a command of `depend()` that is not known, a file that cannot be read) makes
  `services.started` partial only when the system has a service that is not started and that runs a server which a check asks for. Without one, there is nothing that the need could start. The
  scripts `nfs` and `nfsmount` have such commands; what these can print is known by the checksum of their text.
- `services.sysv` does not say that such a script is enabled: it is in no runlevel, and may start only behind a condition.

**A line of `/etc/inittab`.** `services.started` has its program with the kind `inittab`, and the servers that it runs through a shell or a
script, as for a unit. The options of sshd, snmpd and vsftpd in such a line count too.

- The actions `sysinit`, `boot`, `bootwait`, `wait`, `once`, `respawn` and `askfirst` count, those for a key, the power, the shutdown or `off` do
  not. With sysvinit a line has to be for the runlevel of `initdefault`, and `/etc/inittab.d/*.tab` is read; the init of BusyBox ignores runlevels.
- systemd and openrc-init do not read the file. When the init is not known it counts.
- The lines that enter the runlevels of OpenRC and the gettys are no services.

**NFS servers that are programs of their own**: `services.no-nfs-server` knows NFS-Ganesha (`ganesha.nfsd`) and unfs3 (`unfsd`). Their exports are
not read, also not when `/etc/exports` is there: NFS-Ganesha has its own file, and unfsd can be given another. `services.review-nfs-other` asks
for a review.

Not seen: what a script of `/etc/local.d` or `rc.local` starts, a server that a runlevel for the boot loader starts, and what the init of BusyBox
does when there is no `/etc/inittab` (it runs `/etc/init.d/rcS`).

## Amendment: what a removed package leaves behind (2026-12-25, issue #631)

`apt remove` deletes the unit file and the program, and keeps the link that enables the unit, the init script and its start links until `apt
purge`. These counted: "time synchronization is enabled" passed after chrony was removed, and "SNMP is not started" went on failing after
snmpd was. On CentOS 7 `yum remove` leaves the links of nfs-server and rpcbind.socket. OpenRC was right already: `apk del` leaves an entry in the
runlevel that leads to nothing, which does not count.

We installed and removed about 60 packages on Debian 12 and 13, Ubuntu 22.04 to 26.04, CentOS 7, Rocky Linux 9 and Alpine 3.22, and booted systemd 239, 249, 252,
257 and 259 with a unit for each case below. For systemd 219 (CentOS 7) we asked `systemd --test` which units it loads, and its generator which
units it makes.

The rules only take away from what the links and scripts enable, and only what no version of systemd that we support starts. They turn nothing
else on: some checks want a service off and others want one on (time synchronization, a firewall, updates), so counting too much is a false
pass as well.

- **An enabling link without a unit file does not count**, and `services.units` does not list the unit. The name of the link is what matters:
  the unit file can be in any unit directory, be an alias, or be the template of an instance. Only drop-ins are no unit file.
  A link to a file in another place counts when no unit directory has the name: systemd 219 of CentOS 7 loads that file, the later ones do not.
- **A unit file with the name in any unit directory is enough for the link to count**, also when it is not the one that takes precedence. When
  `/etc/systemd/system` has a link to nothing, or for an alias of a masked unit, systemd 219 and 239 start the file of the next
  directory; 249 and later start nothing.
- systemd makes a unit of an init script that has no unit file, so **a link with the name of an init script does count**, also
  when no start link starts it. The name can be that of the script, without `.sh`, or one of its `Provides:` line, or that of an alias of such
  a unit (252 starts that one, 239 does not). It does not count when the script's own unit is masked or has a file: systemd passes over the script.
  `services.units` lists the unit as enabled, and `services.started` has the script.
- **A script that cannot be read may provide any name.** When a link without a unit file is left and no other script explains it, `services.units` and
  `services.started` are partial: checks that want a service on or off are `ERROR`, neither is decided. Root reads every script.
- Mounts, swaps, slices, scopes and devices need no file, so their links count as before.
- **An init script that is not executable does not count.** dpkg takes that right from the script of a removed package, and neither systemd
  nor sysvinit runs it then.
- Ubuntu 22.04 leaves the script executable. It masks the unit, but `tftpd-hpa` and `xinetd` have none: systemd makes one, whose script ends
  at once, and the unit stays active (exited). **A script does not count when it ends because its program is not there**, which is
  known only when the script has nothing but plain assignments before a line such as `test -x $DAEMON || exit 0`. Any other line before it
  (a file that is sourced, a function, a command) can change what happens, and the script counts. So does its unit,
  and one that has other commands or files of its own (`BindPaths=`, `ExtensionImages=`, `RootImage=`, ...), where the program can be, or whose script
  is not known because of a specifier. Drop-ins of a unit that systemd makes of a script are read for this too, and
  for the programs that they add. `services.active` does not have the unit of a script that does not count and that has exited.
- **Otherwise what cannot be told counts as it did, by its link.** When a unit directory cannot be read, no unit is taken to be gone. On an image or with `--root` a
  file is known to be gone only from a directory that has other files, at each step of the links that lead to it: anything else may be on a file
  system that is not mounted. On a running host nothing is there. A file of `/run` or `/proc` that a script tests for says nothing.

`other_ssh` had two of these rules of its own (issue #615) and now uses these.

Not changed: the entries of inetd and xinetd count although inetd or xinetd itself was removed. Removing a server with apt leaves no active line
in `/etc/inetd.conf`, and the entries that the package of xinetd leaves are disabled, so only an entry that somebody turned on
is left. Not seen for an image: a unit that a generator makes (Quadlet of Podman) and that a link in `/etc` with no unit file enables.

## Amendment: which configuration BIND reads, and what its zones take from it (2026-12-25, issue #634)

The checks of zone transfers and dynamic updates read the usual `named.conf`, and an `allow-update` only in the zone. So `allow-update { any; }`
in `options` passed, and so did a server that `NAMEDCONF=` or `OPTIONS="-c ..."` starts with another file. We compared the verdicts with
transfers and updates of a client without a key, on Debian 12 and 13, Ubuntu 22.04 and 24.04, Rocky Linux 8 and 9 and CentOS 7 (BIND 9.11 to 9.20).

- named is found as sshd and snmpd are, with its options: `-c`, and `-t`, below which the file, its includes and the links there are looked up. Each
  server that is started counts. A path or an option that is not known makes `bind.zones` partial, so that the checks `ERROR` unless a zone is open.
- `named-chroot.service` of Red Hat bind mounts the files of `/etc/named-chroot.files` when it starts. Those that are missing or empty below
  the new root are read where they come from, so an image and a stopped server have the same verdict as a running one.
- `allow-transfer`, `allow-update` and `allow-update-forwarding` come from the zone, else from the view, else from the options. An `update-policy` in the
  zone counts before an inherited `allow-update`. A mirror zone takes no `allow-transfer` from outside.
- An address match list is read as BIND does: the first element that matches a client counts, `none` is `!any`, and a list in the list that turns a client
  away does not match it. Keywords and names of an acl have no case. A list that lets in an eighth of the IPv4 or IPv6 addresses (`/3`) is open to anyone.
- **A secondary with `allow-update-forwarding { any; }` fails** the check of updates. It passes updates of anyone on, and a primary that trusts its address
  takes them (tried). When the primary asks for a key nothing can be changed, but the secondary does not see that; waive the check then.
- **Without `allow-transfer` nobody may transfer a zone since BIND 9.20.0** (before, everybody). The default counts as closed only when the
  package that has `/usr/sbin/named` is 9.20 or later, and that is no link. For another build (`named-pkcs11` and `named-sdb` of Red Hat, one built
  from source), or a version that is not known, it counts as open.
- A path without a leading slash is in the `directory` of the options, or before that line in the working directory, not next to the file that names it.
- The files of BIND are on the denylist wherever its `etc` directory is (a chroot, `/usr/local`), and only its parser reads them. It refuses links to other
  secrets, and no problem has a word of a file (an include is named by the line that has it), because what is in the wrong place may be a key.

Not seen: zones that are not in the configuration (`rndc addzone`, a catalog zone, DLZ and `dyndb`), and lists of smaller
networks that add up to all addresses. Nor that a list with a `!` turns an `any` before it around: with an acl `x` of `any`, `any; !x;` lets nobody in, and
`!{ any; !x; }; 0/1;` lets half of the IPv4 addresses in. The templates of BIND 9.21 make the facts partial.

### An include with a pattern (2026-12-25, issue #648)

`include "/etc/bind/zones.d/*.conf";` was looked up as a file of that name, so both checks were `ERROR`. We compared the zones that
vmsctl reads, and their order, with those of `named-checkconf -p` for random trees of files, links and patterns, on Debian 12 and 13, Ubuntu 22.04,
Alpine 3.22 and Rocky Linux 9.

- BIND takes patterns since 9.17.0, so a release since 9.18. No distribution that we looked at has them in an older one (9.16 of Rocky Linux 8 and 9 and of
  upstream, 9.11 of Rocky Linux 8 and Amazon Linux 2): there a pattern is a name, and named does not start without a file of that name. The version is that of the package, as for the default
  of `allow-transfer`. When it is not known, an include with a pattern makes the facts partial, also when a file of that name exists.
- The files are those of glob(3) in the C locale, which named sets itself: a `?` is one byte, and names with a dot in front need one in the pattern. There is no `{a,b}` and no `~`.
  **They are read from the last name to the first**, because BIND opens them all, each on top of the last. A relative pattern is in
  the directory at that line for all of its files. The order decides where the relative paths in the files are, when one of them has the `directory` of the options.
- named does not start when no file matches, when a directory or a link to nothing does, and when a file includes itself; each is an `ERROR` here. Other mistakes that it
  refuses, such as a zone that is there twice, are not looked for. Also an `ERROR` is a pattern that vmsctl does not know (`[[:alpha:]]`), a link to nothing in place of a directory, and
  a path that goes up (`..`) from a link, except below a new root, where all links are followed as the server sees them.
- named reads a file that is a link to `/dev/null` as an empty one, but here it is an `ERROR`, because it is not a regular file.
- Of what could not be read, the first 50 problems are kept: an `ERROR` needs one, and a file can have one in every line.
- BIND goes on with a statement in the next file. vmsctl does not, so an included file whose last statement does not end there is an `ERROR`.
- Every file that matches is read as any that is included, through the denylist and in the scan root. So keys in a directory of their own (`/etc/bind/keys/*.key`)
  are still refused, and the reason names the line and the file. At most 4096 files and 64 MiB are read, and the names looked at are limited too.

### The words of an address match list (2026-12-25, issue #659)

`allow-transfer { 0.0.0.0 / 0; };` passed: vmsctl read the address and left out the rest. We compared random lists, as written and as
`named-checkconf -p` prints them, on Debian 12 and 13 and Rocky Linux 9, and tried the main cases with a transfer and an update.

- A slash is a word of its own to BIND, so blanks, new lines and comments may be around it.
- A string is the name of an acl, also when it has the text of an address, a keyword or a `!`: `"10.0.0.1"` and `"key"`. Only `any`, `none`, `localhost` and
  `localnets` are the same with quotes. What only looks like an address (`999`, `010`) is a name too.
- An element with words that are left over, a second `!`, nothing after the `!` or no `;` is an `ERROR`,
  also after one that decides for everybody. named does not start with those. Not looked for: an element that is empty, and what is wrong in a `geoip`.
- A network with bits below its prefix is read as the network that it is in: `7.7.7.7/0` is everybody. BIND 9.11 does so with a warning. Since 9.16 named does not start.
- A name is compared by its bytes, and only the letters from A to Z have no case. A file may be in EUC-KR.
- An IPv6 address with a zone (`fe80::1%1`) is an `ERROR` too, although named takes it.

## Amendment: which shares of Samba are open to guests (2026-12-25, issue #635)

The check of guest shares read `/etc/samba/smb.conf` for `guest ok`. Shares that users made (`net usershare`), shares in the registry, `guest only`, and a
smbd that `SMBDOPTIONS="-s ..."` starts with another file passed. We compared the verdicts with what `smbclient -N` could read, on Debian 12 and 13,
Ubuntu 24.04 and Rocky Linux 9 (Samba 4.17 to 4.24), and read the source of Samba 4.22.

- smbd is found as sshd, snmpd and named are, with its options: `-s`, `--configfile`, and `SMB_CONF_PATH` of the environment, which counts when no option names a
  file or the option names the usual one. The `samba` of a domain controller starts smbd with its own file. A path or an option that is not known (`--option` sets a
  parameter) makes `samba.shares` partial, so that the check `ERROR`s unless a guest share is found.
- smb.conf is read as Samba reads it: what comes before the first section is of `[global]`, a comment is not continued by a backslash, a
  share takes what `[global]` said before it, and `copy` gives a share what it does not set itself. `guest only` opens a share without `guest ok`.
  A line that Samba does not take ends the reading: smbd does not start with it, but one that runs keeps what came before when it reads the file again.
  When `config file` names another file that exists, that file counts instead; one with a macro makes the facts partial. Beside
  `config backend = registry` it has no say, whatever comes first.
- On a running host the TCP ports that a smbd listens on are compared with `smb ports` (or `-p`) of the configurations that were read. A port that none of
  them has belongs to a smbd that something else starts (`/etc/rc.local`), with a file that is not known, and makes the facts partial. So does a smbd that listens when
  nothing is seen that starts one. The ports are not compared when `smb ports` is not a list of numbers, or when `rpc_server:` or `rpc_daemon:` parameters make
  smbd listen for RPC (up to Samba 4.15).
- The file of a user share counts when smbd takes it: its directory is root's, sticky and not writable by all, the file is no link, at most 10 KiB and not writable by all, and
  the shared directory is of the same user (`usershare owner only`). When `usershare allow guests` is off the file has no say, and `guest ok` of `[global]` or of the
  template counts. At most 5000 files are read, because users can write there.
- The registry of Samba is a TDB file, which is not read: `registry shares`, `config backend = registry` and `include = registry` make the facts partial.

Counted on purpose, although no guest could read files: a user share whose directory is missing or is an empty directory of root (what is mounted there may come back), whose ACL lets no guest in, which
`usershare prefix deny list` refuses, or whose name a share of smb.conf has; a share without a path; and a share of a printer. Not seen: a value that Samba does not take
in a parameter that has nothing to do with guests. A smbd that runs then keeps a guest share that a later line closes. Nor a second smbd that `/etc/rc.local` or a user
starts, when it has the same ports on another address, and when the target is an image or a root directory, or vmsctl does not run as root.

## Amendment: servers that a script of another name starts (2026-12-25, issue #651)

sshd, snmpd, vsftpd, named and smbd were found in an init script with another name only when the script had their full path as it is. With
`DAEMON=$PREFIX/sbin/smbd`, `prog=smbd`, a loop over names, or a function that is given the name, the checks of that server passed or did not
apply. What a script that a unit, OpenRC or init runs starts was not looked at. We ran each form with the smbd of Debian 12.

- The reader of issue #608 follows the script, and is told now which of these servers it runs: as the program of a command, as what
  `start-stop-daemon` and the like start, or by its full path in the arguments of another program. A function of the script, or of a file that it reads, is followed where it is called,
  with its arguments and the variables of then. So is what a here-document gives to a shell.
  After `--` the options of `start-stop-daemon` end: `-K` and `-T` are those of the server then. A command that only tests something (`sshd -t`, `named -v`, by the same reader of options as for a unit) starts none.
- **Only which server it is counts, not its options**, also when they are plain to see. A shell can put them together in any way, so the
  configuration is not known, and the checks `ERROR`. The packaged scripts, known by their checksums, are as before. For sshd the options file of
  Debian's and Red Hat's script counts only for a script with their name that starts the usual program: `/etc/init.d/sshd` with
  `SSHD=/opt/ssh/sbin/sshd`, also as one of two choices, passed by `/etc/ssh/sshd_config`.
- **A program that is not known counts as a server only with a sign of it**: the rest of its name fits (`$DIR/smb$X`), and a variable,
  a list or the name of the init script (as a whole word) has the name of the server. Most scripts run something that is not known, and no check would say anything otherwise. The name in a message
  (`"a file named x"`), a comment, an option such as `--chuid named`, or after `service` and the like is none. Nor is a call of another init
  script that starts nothing (`/etc/init.d/$s stop`, `status` or `reload`). With `start`, `restart` or `force-reload`, or without
  an argument, it is one. The words of an array are signs as those of a list, and so are the keys of an associative one.
- **What a variable says to stop or to test something is not believed**, because another branch, or a function that is not called, can have set
  it: `A=start; [ "$1" = stop ] && A=stop; /etc/init.d/x $A`, `OP=--stop`, `OPTS=-t`. Only the word itself in the command counts. Of an array that gets
  words twice, all of them count.
- A text that is not read to its end (it takes too long) counts when what was read has the name of the server anywhere but in a message.
  More would make the checks `ERROR` on hosts with ordinary long scripts, as the one of `network` in CentOS 6 and `dkms`. What follows a quote
  without an end is read from the next line on.
- When a script, or a file with the program that a script reads, cannot be read, nothing is known of any of these servers. A file of `/usr/bin`
  and the like that is not started by a shell is taken for a program. Root reads every file.
- `services.started` has the server with the script or unit, so that the checks of a server apply. For snmpd and vsftpd, whose checks have no other
  fact that says so, it is partial when one of them may be started.
- `su --command=X`, `-cX` and `-lc X` are followed as `su -c X`, the program of `start-stop-daemon --exec` as any other, and
  `command` with `command_args` of an OpenRC script too. This counts for all servers that a check wants off.

We read the 1842 init scripts of Debian 12 and CentOS 6 and 7 with EPEL, the 778 scripts of OpenRC of Alpine 3.22, and 1854 units of Debian 12 and CentOS 7: a server is
seen in the scripts and units that start it, and in no other one.

Not seen: a script in another language, one that comes after so many long ones (12 MiB, see the amendment of issue #684) that it is not read any more, a program that a helper outside the script's text names,
and a server that a script only names in a file which a compiled program reads. Also a here-document with a table that `while read` reads, a service that a script starts with `service smbd start`,
`run-parts`, a program that a glob selects, and a whole command as one string (`daemon "sshd -f x"`, `for c in "nmbd -D" "smbd -D"`). Nor a loop with `shift` in a function,
`for d;`, a list with other separators (`L=nmbd,smbd` with `IFS=,`, `nmbd:-D`), and `mapfile`.

Counted, although nothing starts the server: a script with the name of a server in a list and a program that is not known, also when the one has nothing to do with the
other (`for p in $PROCS; do $TOOL $p; done`). To tell them apart, each value would need to know where its parts come from.

## Amendment: which program an entry of inetd or xinetd runs (2026-12-25, issue #641)

`rstatd/2-5 dgram rpc/udp wait root /usr/sbin/tcpd rpc.rstatd` passed `services.no-rpc`: the program was the word `rpc.rstatd`, and the service
`rstatd/2-5`. We ran about 45 forms of an entry, and random mixes of them, with openbsd-inetd, inetutils-inetd, the inetd of BusyBox and xinetd, and the tcpd of Debian 12,
and compared which program ran with the verdict.

- tcpd runs what `argv[0]` says: a name is looked up in `/usr/sbin`, the directory it was built with (the same one in Debian 12, CentOS 7 and openSUSE Leap), and
  so is a relative path. This holds for a link to tcpd, or a copy, with any name. Without a name it runs nothing.
- `argv[0]` is the first argument of an inetd line, and of an xinetd entry with the flag `NAMEINARGS`. A program called tcpd does not work from xinetd without the
  flag; the server that the entry names counts all the same.
- The server that a shell, a script, `env`, BusyBox or a link runs counts, by the reader of issue #608. A program that cannot be told (`sh -c '$SERVER'`), or
  a script that cannot be read, makes `services.started` partial. When nothing is found and `argv[0]` is the name of a server that a check wants off, the program is that
  one: a wrapper. A program that only has the path of such a server in its arguments is listed beside it.
- sshd, snmpd, vsftpd, named, smbd and the other SSH servers are found there too, by the reader of issue #651. Their options are not known then, and the checks `ERROR`.
- The inetd of BusyBox looks for a server without a path in `PATH`. That of inetutils takes quotes off the words, and the others leave them. openbsd-inetd
  reads an indented line as more of the one before. Which inetd reads the file is not known, so each of these counts, and a line with quotes is read in both ways.
- Of several lines for `server`, `server_args`, `flags`, `disable` or `id` in an xinetd entry the first one that xinetd takes counts, and `+=` and `-=` do nothing. It passes over
  a line of `server`, `disable` or `id` that has not exactly one value. The names of the settings have no case.
- **In xinetd's files only a `#` at the start of a line begins a comment.** `disable = yes # closed` has three values, so xinetd passes over it and starts the
  service (Debian 12 and CentOS 7), and the checks fail. The same holds for the lists `enabled` and `disabled`, where the words after the `#` are names of services.
- **`enabled` in the defaults of xinetd wins over `disable = yes` in the service** (issue #670). The original xinetd 2.3.15, which Red Hat, Amazon Linux and a build
  from source have, starts a service that `enabled` names, whatever its `disable` says. The fork that Debian 12 and 13, Ubuntu 22.04 to 26.04 and openSUSE Leap 15.6 have
  keeps it off. We count it as on everywhere: which xinetd reads the file is not certain, also not from the distribution, and a wrong "off" is a false `PASS`. The cost is a
  `FAIL` on Debian for a service that one file enables and the other one disables. That is rare: `enabled` is not in the stock file, whoever uses it to start a
  service there has to set `disable = no` too, and nothing changes for a service that it does not name. A name in `disabled`, or not in an `enabled` list, is off for all of them.
- **A section of xinetd is a header, a line with only `{`, the settings, and a line with only `}`** (from the source of both, which is the same here, and tried).
  Braces elsewhere are text. After anything else (`defaults {`, a word that is no keyword, a setting without a space before its `=`) xinetd passes over all up to
  the next line with only `}`: a service there does not run, and a `disabled` list there disables nothing. Of several `defaults` in one file only the first counts, and those of
  several files are added up. Words end at a space or a tab only: in a file with Windows line ends `defaults` is no keyword, and its lists disable nothing.
- **Where what xinetd reads is not known, the facts are partial**, with one report for a file: a NUL byte, a line of 8192 bytes or more (xinetd cuts it, and reads the rest as a
  new line), and a word on its own in a section, such as the second line of `only_from = 10.0.0.1 \`. The original xinetd writes behind the end of that line and loses a
  part of the next ones, up to the next `}`. A service with such a word is off for all of them, and the loss of a service behind it can only make it off too, so these
  two are no report. It is one when a `defaults` section, an include line or anything else follows in the file: to miss that can start a service.
- A value of `disable` that is neither `yes` nor `no` (`yes` with a carriage return) turns the service off, unless a line with `no` follows: Red Hat's takes that one.
- **Only the inetd of BusyBox joins a line that ends in a backslash with the next one.** It puts nothing between them: `in.tel\` and
  `netd` are one word. openbsd-inetd and inetutils-inetd read the next line as an entry, also after a comment. All readings count.
- In the command line of an entry `$IFS` is a space (`sh -c exec${IFS}/opt/run`), and a program in a folder that is not known (`sh -c $DIR/run`) is not known.
- `services.started[].service` has the name without the address to listen on (`127.0.0.1:telnet`) and the versions of an RPC service.
  `name`, which tells the findings of a check apart, is still the word in the file.
- The work on all entries together is bounded; the programs of those that are left are not known.

Not seen: what the shell of an entry expands besides variables (`sh -c ~/run`, `sh -c /opt/r?n`), or splits at an `IFS` that the entry sets itself; a service that only a port number or an RPC program number tells (`23 stream tcp ...` with a program of another name), a program that `twist` or `spawn` in
`/etc/hosts.allow` starts, and the configuration of rlinetd. The checks that ask for a review of FTP and of Kerberos servers (`in.ftpd`, `proftpd`, `ktelnetd`) do not see
one behind a shell or a script, as for a unit.

## Amendment: how much of a script is read (2026-12-25, issue #684)

`kdump.service` runs on most installed servers of the RHEL family. Its script took more than the limit on the work on one command line (2 MiB
of bytes read), so `services.started` was partial, and about 22 checks were `ERROR` on a stock Rocky Linux 9. Nine tenths of that work was to
write down the variables that each program is run with, to see whether a script was read with them before, also for programs that are no scripts.

- What a program is run with is put together for a script only. The script of kdump takes 3.4 to 4.6 MiB then, from 22. The rest is
  real: it runs `dracut`, `lsinitrd` and `grubby` with 34 different lists of arguments, and what a script starts depends on them.
- **The limit is 12 MiB for a command line**, and 16 MiB (from 4) for the search of the servers whose configuration is read, of which the script of kdump takes up to 13.
- To look at a program that is no script counts as a part of its length. It was free, so that an image with links to one large file
  could take twenty seconds for each command line, before the limit too.
- The commands of a unit share twice the limit, and so do the entries of inetd and xinetd. What a command runs that has too little left is not
  known. To read what a script of OpenRC says of other services keeps the limit of 2 MiB.
- The worst texts that we tried take 1.3 seconds for a command line on a laptop, and 0.3 seconds before. The collector has 30 seconds. When
  they are over it follows no more commands, and the checks are `ERROR`, never `PASS`.

## Amendment: the services of Postfix are judged with their options (2026-12-25, issue #702)

An option of `master.cf` that overrode a parameter made all facts of Postfix incomplete, so the submission service that Postfix ships as an example
made three checks `ERROR` and hid an open relay on port 25. Tried on Postfix 3.5 (Rocky Linux 9) and 3.8 (Ubuntu 24.04), with a client outside
`mynetworks`.

- **Each `smtpd` service is judged** with its `-o` options laid over `main.cf`; a problem names the service. `main.cf` is judged as it is, too,
  so what is open there fails whatever the options say. `disable_vrfy_command` is that of a service that answers VRFY, if there is one.
  Of the entries with the same name and type Postfix uses the last, and so do we.
- **`relay_domains` is that of `main.cf`**: smtpd asks trivial-rewrite, whose options are not followed. Services with other programs do not count.
- **A table that is not followed** (`mysql:`, `regexp:`, ...) in `mynetworks` or `relay_domains` cannot be decided, and a person can look at it:
  `services.review-postfix-relay` is `MANUAL` when there is nothing else wrong or unknown, and `services.postfix-no-open-relay` then does not apply,
  so that it does not pass. The same goes for a `cidr:`, `regexp:` or `pcre:` table in the restriction lists before they refuse: one line of it can
  let everyone in. Tables with exact keys, and those of a database there, are not looked at, as before. Files that cannot be read, conditional macros and restriction classes stay `ERROR`.
- **New `ERROR`s**, where an open relay passed: a `static:` table (also behind `proxy:`) in the restriction lists before their guard, and a class or such a table in the
  recipient list when there is no relay list and `compatibility_level` is below 1, where Postfix 3 has an empty one.
- **A refusal after `warn_if_reject`** is only logged, so it does not close a list.

## Amendment: log servers and containers on the port of a service (2026-12-26, issue #704)

A log server that takes syslog on TCP 514 failed `services.no-r-services`, unless it was rsyslogd or syslog-ng. We ran the programs, and looked which one
has the socket.

- **The log servers that are known** are also Vector, Fluent Bit, `wazuh-remoted`, and Fluentd and Logstash of their packages. The last two run in Ruby and in Java, so
  only the interpreter that the package brings counts (`/opt/fluent/bin/ruby`, `/usr/share/logstash/jdk/bin/java`, and for the older td-agent `/opt/td-agent/bin/ruby` and `/opt/td-agent/embedded/bin/ruby`). Another
  Ruby or Java may run anything, and still counts as rsh. As before the file has to be root's, and without root no program is seen, so the check fails.
  On another port than tcp 514 a log server counts as any program does.
- **A port that Docker or Podman has for a container** has the kind `published`. What serves it is in the container, which vmsctl does not look into: a failure
  that says "rsh" is a guess, and a pass would be one too. `services.review-published-ports` is `MANUAL` then, for the ports of the services of its control, and the check that
  wants the service off does not apply, unless it finds the service elsewhere. The other checks that read `services.started` see the entry as before.
  Each address is an entry of its own, so that an attestation of one container does not cover the next.
- The program that has the port is `docker-proxy`, `dockerd` (with `userland-proxy: false`), `conmon` (Podman 4 as root), and without root `rootlessport`,
  `slirp4netns` or `pasta`. `rootlesskit` (Docker without root) and `passt` are in the list too, but we have not tried them.
- When another program has the socket too, or the program is not root's, the listener counts as the service.

Not seen: a port that is handed over in the firewall only, with no socket on the host (Podman 6 as root, a `hostPort` of Kubernetes), and a program that runs in a
container with the network of the host: it counts as the service when the host does not have the same file. When the facts of the services are incomplete for another
reason and a container has the port, the check is `ERROR` also when the service runs, since it cannot be decided whether it applies.

## Amendment: other instances of Postfix, and every domain as a mailbox domain (2026-12-26, issue #717)

Two open relays passed. Tried on Postfix 3.10 (Debian 13), with a client outside `mynetworks` and a recipient of another domain.

- **Several instances** (`postmulti`): each has a `main.cf` and a `master.cf` of its own, and only those in `/etc/postfix` are read. When
  `multi_instance_directories` or `alternate_config_directories` has a value, `services.review-postfix-relay` is `MANUAL` in place of the `PASS`, and
  `services.postfix-no-vrfy` is `ERROR` in place of its `PASS`. A problem of the first instance stays a `FAIL`. An instance that is not enabled is not told
  apart, and one that `main.cf` does not name is not seen. Both parameters are empty by default, so a host with one instance keeps its results.
- **`virtual_mailbox_domains`** (by default the keys of `virtual_mailbox_maps`) is accepted from anyone, like `relay_domains`. When `virtual_transport` is the
  SMTP client (`smtp:`, `relay:`, or a service of `master.cf` that runs `smtp`) it is judged like `relay_domains`: a `static:` table is a `FAIL`, a table that is not
  followed `MANUAL`, and a file that cannot be read `ERROR`. With recipients listed in `virtual_mailbox_maps` smtpd refuses the others, so every domain
  is then `MANUAL`. A transport that cannot be followed (a conditional macro, or an option of trivial-rewrite) never makes a `FAIL`.
- **With another transport** the mail stays here, unless `transport_maps` says otherwise, which is not followed: only every domain is `MANUAL`, so
  the tables of PostfixAdmin and Dovecot keep their `PASS`.

## Amendment: mydestination that is sent on, and lists of recipients (2026-12-26, issue #732)

Tried on Postfix 3.10 (Debian 13) in the same way.

- **`mydestination`** with every domain is an open relay when `local_transport` is the SMTP client and smtpd takes any recipient. It is judged like `virtual_mailbox_domains` with `virtual_transport`.
  With a transport that keeps the mail and a list of recipients that can be followed (the default is one), only the accounts of the server get mail, whatever the domain: that keeps its `PASS`.
- **Lists of recipients**: smtpd refuses who is not in `relay_recipient_maps`, `virtual_mailbox_maps` or `local_recipient_maps` (by default the accounts of the host). So every domain with such a list
  is `MANUAL`, also for `relay_domains`, which was a `FAIL`. It stays a `FAIL` when the list is empty or has everyone (`static:`), when `receive_override_options` has `no_unknown_recipient_checks`,
  and with `smtpd_reject_unlisted_recipient = no` when no restriction asks for `reject_unlisted_recipient`; also when only an option of a service of `master.cf` says so.
- The configuration of other instances is still not read: that would have to follow which of them start, and with which services.

## Amendment: the defaults of an SSH server that cannot print them (2026-12-26, issues #752 and #753)

On a mounted root and in an image nothing runs `sshd -T`, so every setting that no file has was an ERROR.

- `sshd.config` now has the defaults of the distribution's own server there, for the settings that the built-in checks decide on. They are a table in
  the collector and not in the rules, as the fallback of `ssh.client-alive` is, because one of them depends on the version (`PermitRootLogin` is
  `yes` on Enterprise Linux 7), and because a rule cannot tell which program is started. They are marked as defaults, so the checks that ask for a
  line in the file (`ssh.setting`) decide as before.
- The table is keyed by distribution and version (ADR 0006 §2: a default is known for a version, cited and tested). What `sshd -T` printed with an empty file is in
  `internal/collect/testdata/sshd/defaults.txt`, for the oldest and the newest package that a distribution has had where its OpenSSH changed. A
  distribution that is not in it has no defaults, also when it is derived from one that is (`ID_LIKE`).
- There are none when a server may be another program than the packaged one (a path outside the system directories, another name, a link, a second
  build in `/usr/local/sbin`, a file that is no ELF program and so can be a script that adds options), when a part of the configuration was not read, or when the file is missing. Another
  build that somebody put in the place of the packaged one is not noticed; OpenSSH itself has the same values.
- A keyword that a `Match all` block sets has no default: the server uses the value of the block. It wins over the global lines and the options of the command
  line too, so a keyword with another value there is not known (issue #767). On a live host
  `sshd -T` prints the value of the block, but for that of OpenSSH 7.4 (Enterprise Linux 7).
- `Match User *`, and `*` for `Address`, `LocalAddress`, `Host` and `Version`, count in the same way (issue #769). So do `Address 0.0.0.0/0` and `::/0`, which are for all IPv4 or
  all IPv6 connections, and `Group *`, which is not for a user that does not exist: the global value says nothing for most connections then. That is an `ERROR` also
  where the global value is bad and still counts for the others. `sshd -T` prints none of these blocks but `Version *`, because it gets no user and no address, so this
  holds on a live host too (tried on OpenSSH 8.2, 9.2 and 10.2). A list that leaves somebody out (`*,!10.0.0.0/8`), and networks that only together are all addresses, are blocks for some of the
  connections, which the checks of Match blocks judge. The first block for everyone that has a keyword decides; what later ones say is not looked at.
- `Match LocalPort 22` counts in the same way when 22 is the only port that the server listens on (issue #774): by `Port`, `ListenAddress` with a port, `-p` and `-o`, or by the
  `ListenStream=` of the socket units that start it. Either is enough, as it is not looked at which of them listens. Two blocks for the two ports of a server are blocks for some of the connections.
  In a mounted root of Ubuntu, `ssh.socket` listens on the ports of sshd_config, which `sshd-socket-generator` gives it at boot, unless the administrator wrote a `ListenStream=` for it.
- Without known defaults, the newest `OpenSSH_x.y` in the program tells whether it is older than 8.7, where `ChallengeResponseAuthentication` is a
  keyword of its own, on by default, that turns on `KbdInteractiveAuthentication` (issue #761). When the program does not tell and the two readings differ, the
  keyword is not known.
- `LoginGraceTime` and `ClientAliveInterval` are in seconds, also when the file has a unit, as `sshd -T` prints them.
- The `ENTRYPOINT` and `CMD` of an image are read for options of sshd, also in the text of `sh -c`. An option that can change the configuration (`-o`, another file with `-f`, a variable
  or a program that is not known) lets nothing pass, as another server that is not understood does; ports, addresses and host keys only become unknown. The options are not taken as settings, because a command line can hold a
  secret: the facts, errors and logs say that there are options, and nothing of their text. What a start script, supervisord or runit passes to sshd is not looked at.
  A command that names `sshd_config`, or `/etc/ssh` as a whole, for anything else than `sshd -f` may change the file first: nothing passes then, also when it
  only reads it (issue #767). One that brings the file without its name (`cp -r /conf/* /`) is not noticed.
  A `chmod` or `chown` counts too: without access to `sshd_config.d`, an sshd that does not run as root starts and leaves out the drop-ins (tried on OpenSSH 9.2).
- They count in the same way on a live host whose `sshd -T` refuses because the server has not started, and that has no `sshd -G`.
- The lists of algorithms stay unknown: updates and crypto policies change them.
- With `Match LocalPort` in the configuration, OpenSSH 8.0 and later prints nothing without a port. vmsctl then runs `sshd -T -C lport=1`, also a fixed argv (ADR
  0004). It changes nothing but the blocks for port 1: without a user and an address the other criteria do not match, as without `-C`
  (compared on OpenSSH 8.0 to 10.2). When a block can be for port 1, which a name of `/etc/services` can also stand for, the facts are an error, as before.
- A file that a `chmod`, `chown` or `chgrp` of the command names, also with a pattern, a variable or a loop of the command, or a directory above it with `-R`, does not pass a `file:` check
  (issue #770: `chmod 666 /etc/passwd` in `CMD` passed `files.passwd-perms`). It is an `ERROR`; what fails in the image still fails. A change that
  gives nobody more than now does not count (`chmod 600` of a file with 0600, `chown root:shadow` of a file that has them by the names of the image), so usual commands change no result.
  Where the variable of a loop is not followed, each value of the loops of the command stands for it; where a value is not known, and in a function, every path that the command names but `/` does. Not noticed: other ways to
  change a file (`install -m`, `cp -p`, `setfacl`, `find -exec`, `usermod`), scripts that the command starts, files that are not in the image yet, a name relative to the
  `WORKDIR`, and one that goes over a link of the image. More shapes are missed: the reader knows the usual forms of the shell and not all of them. A mode in letters that adds or sets rights (`u=rw,go=r`) always counts. The checks that
  walk the whole file system or the home directories (`files.world-writable`, `files.unowned`, `homes.owner-perms`) do not look at the command: many images give a data
  directory to their user when they start, and each such command would leave all of these open.

## Amendment: the other instances of Postfix are read (2026-12-26, issue #746)

`services.postfix-no-vrfy` was `ERROR`, and the relay review `MANUAL`, on every host with several instances. Tried with `postmulti` on Postfix 3.7 (Debian 12) and 3.5 (Rocky Linux 9).

- **Which are read**: each directory in `multi_instance_directories` and `alternate_config_directories`, its `main.cf` and `master.cf`, through the generic read with the denylist. An instance takes nothing from the
  `main.cf` of the first one: with `disable_vrfy_command = yes` only there, the others answer VRFY.
- **Which services it has**: those that `master_service_disable` leaves. The first pattern that matches decides (`inet`, `smtp/inet`, `smtp.inet`, in any case; `!` keeps the service). Postfix 2.10 (CentOS 7) does not know `smtp/inet`, so there the service counts as one that runs. `postmulti` creates an instance
  with `master_service_disable = inet`. Without an smtpd service it takes no mail from the network, and nothing of it is judged. That includes an smtpd behind postscreen (`pass`) when no
  `inet` service is left. A macro that is not followed there makes it unknown whether the service runs.
- **Other services on the network**: qmqpd takes mail as well, and has no list that keeps it from relaying but its own. An `inet` service that is not smtpd or postscreen, and not one that is known to take no mail, is `MANUAL`, also in the first instance (issue #760: qmqpd 3.7 took a mail for another domain there). One on a loopback address, such as a content filter on `127.0.0.1:10025`, is left out: only the host itself reaches it.
- **A path with `..`** is not followed for an instance: behind a link it leads elsewhere than its text says. For the files and cidr: tables of `mynetworks` and the other
  lists the links are followed, as Postfix does (issue #760).
- **Which are started**: `postfix start` starts those in `multi_instance_directories` with `multi_instance_enable = yes` in their own `main.cf`, by way of `multi_instance_wrapper`. Only these can make a `FAIL`. For any other
  (not enabled, no wrapper, only in `alternate_config_directories`, services that are not known) a problem stays `MANUAL` for relaying and `ERROR` for VRFY: a unit of its own or a person may start it.
- **When none has a problem** the result is a `PASS`, whichever of them start. One whose files cannot be read keeps the results of before.
- **One fact**: `disable_vrfy_command` is that of the first instance unless another one that is started answers VRFY; its source names the file. What an instance relays names its directory.
- **The first instance** loses the services that `master_service_disable` turns off too, also where it is the only one: MULTI_INSTANCE_README sets `inet` there, and nothing listens then. Without an smtpd left it answers no VRFY
  and its `main.cf` is not judged for relaying. It is still judged when it is not started (`multi_instance_enable = no` with a wrapper).
