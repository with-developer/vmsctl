# Scanning a machine image or a snapshot before it is used

A pipeline that builds machine images (a disk image from Packer or a similar builder, an AMI, a VM template) can scan
each image before it is promoted, the same way a container image is scanned before it is pushed
([docs/images.md](images.md)). The image is never booted: its root filesystem is mounted read-only and scanned with
`--root`, and the scan reads it like any other host, with the limits of a system that is not running (below).

The commands on this page were run on Ubuntu 24.04 (in a privileged container under Docker on macOS) with vmsctl
0.49, on a raw disk image with one partition holding an Ubuntu 24.04 root filesystem.

## 1. Mount the image read-only

A raw disk image (`disk.raw`) holds a partition table; the root filesystem starts at an offset. Find it, and mount that
partition read-only. `noload` keeps ext4 from replaying its journal, which would write to the image:

```sh
fdisk -l disk.raw
start=$(sfdisk --dump disk.raw | sed -n 's/.*start= *\([0-9]*\).*/\1/p' | head -1)
sudo mkdir -p /mnt/image
sudo mount -o ro,noload,loop,offset=$((start * 512)) disk.raw /mnt/image
```

```text
Device     Boot Start     End Sectors Size Id Type
disk.raw1        2048 4194303 4192256   2G 83 Linux
```

A disk with several partitions has its root filesystem in one of them: take that one's start. On a machine with udev,
`losetup --find --show --read-only --partscan disk.raw` gives a device per partition (`/dev/loop0p1`, ...) instead.
For an XFS root, use `-o ro,norecovery` instead of `noload`.

**A cloud snapshot** (an AMI's EBS snapshot, a disk snapshot on another cloud) is the same once it is a disk: create a
volume from the snapshot, attach it to a build machine that is not the one it came from, and mount its root partition
read-only as above (`/dev/nvme1n1p1` or whatever the attached disk is called; no loop device or offset is needed).
Detach and delete the volume afterwards.

## 2. Scan it

```sh
sudo vmsctl scan --root /mnt/image --profile essentials --fail-on high
```

```text
vmsctl v0.49 · essentials · (no host name) (Ubuntu 24.04.5 LTS)
mounted root /mnt/image: live checks are not available

✗ FAIL   ES-07  Password hashes are protected [high]
    ✗ files.shadow-perms — /etc/shadow is owned by root and readable by root only
        /etc/shadow: root:shadow 0640 — mode 0640 exceeds 0400
...
essentials: 32 controls — 13 FAIL, 1 ERROR, 2 MANUAL, 7 PASS, 9 NOT_APPLICABLE
vmsctl: 5 control(s) failed or could not be checked at severity high or above
```

The exit code is 1 when a control at `--fail-on` severity or above failed (or could not be checked), 0 otherwise: the
pipeline step fails and the image is not promoted. Keep the result for the record, then unmount:

```sh
sudo vmsctl scan --root /mnt/image --profile essentials --format json --output result.json --fail-on none
sudo umount /mnt/image
```

`--format sarif` gives a report for a code-scanning view, `--format junit` one for a test view, and `--push` sends the
result to a fleet server ([docs/fleet.md](fleet.md)). The scan writes nothing to the image: it reads the files only.

## What a scan of a mounted root cannot see

The image is not running, so what only a running system has is not there:

- **Kernel parameters** come from the files of sysctl.d. One the files do not set has no known value: its check
  reports ERROR (above: ES-22), except where every kernel has the same default. That is so for some parameters of `net.ipv4`: source
  routing and the answers to broadcasts are off by default (PASS), ICMP redirects are on and `log_martians` is off (FAIL). A value that the files give only to the network interfaces (`net.ipv4.conf.default.rp_filter = 1`
  with `all` at 0) is ERROR as well: which interfaces the host has, and what they hold, is not in the files. A parameter that a hidden file (a name that starts with a dot, such as `.99-hardening.conf`) changes is
  ERROR too: systemd-sysctl skips hidden files and procps's `sysctl --system` applies them, and which of the two applies
  the configuration at boot is not known from the files. So is a parameter that only a wildcard line
  (`net.ipv4.conf.*.log_martians = 1`) sets, because older versions of both tools ignore wildcards; set the parameter by
  its own name (`net.ipv4.conf.all.log_martians = 1`) and the check can decide. `/etc/sysctl.conf` can leave a parameter
  undecided as well: `sysctl --system` reads it after all other files, but systemd-sysctl, which applies the files at boot,
  reads it only where a link such as `/etc/sysctl.d/99-sysctl.conf` leads to it (Debian 13 and Ubuntu 26.04 no longer have
  that link), and in the place of the link's name, so a later file can set another value. A parameter that comes out
  differently is ERROR; set it in a file of `/etc/sysctl.d` instead. (On Enterprise Linux 7 both tools read the file last.)
  Where ufw starts at boot it applies `/etc/ufw/sysctl.conf` as well, which on Ubuntu 24.04 turns `log_martians` off. systemd does not order ufw and
  systemd-sysctl, so a parameter that the two set to different values is ERROR: set it to the same value in both files.
  For ICMP redirects the lines about single interfaces count too: one that turns them on
  (`net.ipv4.conf.eth0.send_redirects = 1`) fails `sysctl.icmp-redirects`, and a wildcard that does is ERROR.
- **The SSH server** is read from its configuration files, and from the options that its unit or init script gives it, not from
  `sshd -T`. A setting that they do not make is the default of the distribution's own OpenSSH server: vmsctl knows it for
  Ubuntu 22.04, 24.04 and 26.04, Debian 12 and 13, RHEL, Rocky Linux and AlmaLinux 9 and 10, RHEL and CentOS 7, Amazon Linux 2023
  and Alpine Linux 3.22, for every setting that a check decides on except the lists of algorithms (`Ciphers`, `MACs`,
  `KexAlgorithms`). A list that is not set is ERROR (ES-28 of `essentials`), and so is every setting that is not made on another distribution or version, for a server that is not the distribution's own (`/usr/local/sbin/sshd`),
  and when a file that sshd_config includes cannot be read. The same goes for what a `Match` block for everyone sets to another value than the lines before it (`Match all`, `Match User *`, `Match Address 0.0.0.0/0`). For a container image, an `ENTRYPOINT` or `CMD` that itself gives
  sshd an option such as `-o`, or another file with `-f`, keeps these checks from passing, and so does one that names `sshd_config` or `/etc/ssh` for anything else (`echo ... >> /etc/ssh/sshd_config`). Options that a start script, supervisord or runit gives to sshd are not looked at.
- **Running services, listening sockets and the live firewall rules** are not seen: checks of services look at what
  starts at boot (unit files, inetd), and the firewall check at what is enabled to start.

None of these is a PASS by guess: what cannot be decided is ERROR or MANUAL. If the image is booted in the pipeline
anyway (a test VM), a scan inside it (`sudo vmsctl scan`) sees all of it; with Packer, the last shell provisioner can
run that scan before the image is captured.

## Gating on the result

- `--fail-on high|medium|low` sets the lowest severity that fails the step (default `low`); `--fail-on none` never fails it. Exit code 2 means the scan could not run.
- A finding you have decided to accept for these images goes into `vmsctl.yaml` as a waiver, with a reason and an expiry
  date ([docs/configuration.md](configuration.md#waivers)): the control is then `WAIVED` and does not fail the step.
  vmsctl reads `vmsctl.yaml` from the machine running the scan, never from the mounted image.
- Compare two images with `vmsctl diff old.json new.json`: what got worse or better between builds.
