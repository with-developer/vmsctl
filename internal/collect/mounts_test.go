package collect

import (
	"context"
	"fmt"
	"io/fs"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/with-developer/vmsctl/internal/engine"
	"github.com/with-developer/vmsctl/internal/hostfs"
)

// mountsHost is a Rocky Linux 9 (systemd 252 in a privileged container, on loop devices) with a file system for each directory that has the
// options of the STIG. A content that begins with a NUL is the target of a link.
func mountsHost(t testing.TB, changes map[string]string) *hostfs.MemFS {
	t.Helper()
	files := loadTree(t, "mounts/rocky-9")
	files["/proc/self/mountinfo"] = files["/proc/1/mountinfo"]
	files["/usr/lib/systemd/systemd"] = ""
	files["/dev/null"] = ""
	if table, ok := changes["/proc/1/mountinfo"]; ok && changes["/proc/self/mountinfo"] == "" {
		files["/proc/self/mountinfo"] = table
	}
	maps.Copy(files, changes)
	m := hostfs.NewMemFS()
	for name, content := range files {
		if target, ok := strings.CutPrefix(content, "\x00"); ok {
			m.AddSymlink(name, target)
		} else {
			m.AddFile(name, content, 0o644, 0, 0)
		}
	}
	return m
}

func mountFacts(t testing.TB, m *hostfs.MemFS, live bool) (*Mounts, engine.Facts) {
	t.Helper()
	f, err := mountsCollector{}.Collect(context.Background(), hostfs.NewTestHost(m, nil, live))
	if err != nil {
		t.Fatal(err)
	}
	return f.Value.(*Mounts), f
}

// answer is the fact about a directory ("/home") or a directory with an option ("/home nodev"), "?" when it is not known, and the reason.
func answer(m *Mounts, f engine.Facts, key string) string {
	s, ok := m.Separate[key]
	field := "separate."
	if strings.Contains(key, " ") {
		s, ok = m.Options[key]
		field = "options."
	}
	if slices.Contains(f.Unknown, field+key) == ok {
		return "both known and unknown"
	}
	if !ok {
		return "? " + strings.Join(f.Skipped, "; ")
	}
	return s.Value + " " + s.Source
}

func TestMountsOfRocky9(t *testing.T) {
	t.Parallel()
	for _, live := range []bool{true, false} {
		m, f := mountFacts(t, mountsHost(t, nil), live)
		if len(f.Unknown) != 0 || len(f.Partial) != 0 || len(f.Skipped) != 0 {
			t.Errorf("live %v: unknown %v, partial %v, skipped %v", live, f.Unknown, f.Partial, f.Skipped)
		}
		for _, dir := range append([]string{auditdLog}, mountPaths...) {
			for _, key := range []string{dir, dir + " nodev", dir + " nosuid", dir + " noexec"} {
				want := "yes"
				if key == "/boot/efi nodev" && !live || key == "/boot/efi noexec" || key == "/boot/efi nodev" {
					want = "no"
				}
				if got := answer(m, f, key); !strings.HasPrefix(got, want+" ") {
					t.Errorf("live %v: %s: %s", live, key, got)
				}
			}
		}
		if m.Types["/boot/efi"] != "vfat" || m.Types["/home"] != "ext4" || m.Types["/tmp"] != "tmpfs" || m.Types[auditdLog] != "ext4" {
			t.Errorf("live %v: %v", live, m.Types)
		}
	}
}

func TestMountsAsInstalled(t *testing.T) {
	t.Parallel()
	const root = "4335 3335 253:0 / / rw,relatime - xfs /dev/mapper/rl-root rw\n"
	shm := "4343 4335 0:555 / /dev/shm rw,nosuid,nodev - tmpfs tmpfs rw\n"
	files := map[string]string{"/etc/fstab": "/dev/mapper/rl-root / xfs defaults 0 0\n", "/proc/1/mountinfo": root + shm}
	for _, live := range []bool{true, false} {
		m, f := mountFacts(t, mountsHost(t, files), live)
		if len(f.Unknown) != 0 {
			t.Errorf("live %v: %v", live, f.Unknown)
		}
		for key, want := range map[string]string{"/home": "no", "/tmp nodev": "no", "/dev/shm": "yes", "/dev/shm nodev": "yes", "/dev/shm nosuid": "yes", "/dev/shm noexec": "no"} {
			if got := answer(m, f, key); !strings.HasPrefix(got, want+" ") {
				t.Errorf("live %v: %s: %s", live, key, got)
			}
		}
		if typ, ok := m.Types["/boot/efi"]; !ok || typ != "" {
			t.Errorf("live %v: types %v", live, m.Types)
		}
	}
}

// What each of these does was seen on Rocky Linux 9 (systemd 252, util-linux 2.37.4).
func TestMounts(t *testing.T) {
	t.Parallel()
	const (
		table  = "/proc/1/mountinfo"
		root   = "1 0 253:0 / / rw - xfs /dev/mapper/rl-root rw\n"
		fstab  = "/etc/fstab"
		rootfs = "/dev/mapper/rl-root / xfs defaults 0 0\n"
		etc    = "/etc/systemd/system/"
		lib    = "/usr/lib/systemd/system/"
		wants  = "/etc/systemd/system/local-fs.target.wants/"
		mask   = "\x00/dev/null"
	)
	const data = "2 1 253:1 / /data rw,nodev - xfs /dev/sdb1 rw\n"
	long := strings.Repeat("한글", 12) // four bytes for each byte in the name of the unit
	home := func(options string) string { return "2 1 253:1 / /home " + options + " - xfs /dev/mapper/rl-home rw\n" }
	homeLine := func(options string) string { return "/dev/mapper/rl-home /home xfs " + options + " 0 0\n" }
	for _, tt := range []struct {
		name  string
		files map[string]string
		key   string
		live  string // the answer on a running host, "-" for not asked
		root  string // the answer in a mounted root
	}{
		{"mounted with it, not in /etc/fstab at all", map[string]string{table: root + home("rw,nodev"), fstab: rootfs}, "/home nodev", "yes xfs is mounted at /home now with nodev", "no nothing sets up a file system for /home"},
		{"mounted with it, and the line does not have it", map[string]string{table: root + home("rw,nodev"), fstab: rootfs + homeLine("defaults")}, "/home nodev",
			"no xfs is mounted at /home now with nodev, but not after the next mount: /etc/fstab:2 mounts it without nodev", "no /etc/fstab:2 mounts it without nodev"},
		{"in the line, and not remounted", map[string]string{table: root + home("rw"), fstab: rootfs + homeLine("nodev")}, "/home nodev", "no xfs is mounted at /home now without nodev", "yes /etc/fstab:2 has nodev"},
		{"in the line, and nothing mounted", map[string]string{table: root, fstab: rootfs + homeLine("nodev")}, "/home nodev", "no nothing is mounted at /home now", "yes /etc/fstab:2 has nodev"},
		{"nodev and then dev", map[string]string{table: root, fstab: rootfs + homeLine("nodev,dev")}, "/home nodev", "-", "no /etc/fstab:2"},
		{"two lines, one without it", map[string]string{table: root, fstab: rootfs + homeLine("nodev") + homeLine("defaults")}, "/home nodev", "-", "no /etc/fstab:3"},
		{"the mount point has a slash at its end", map[string]string{table: root, fstab: rootfs + "/dev/mapper/rl-home /home/ xfs nodev 0 0\n"}, "/home nodev", "-", "yes /etc/fstab:2"},
		{"a disk that a boot does not mount", map[string]string{table: root, fstab: rootfs + homeLine("noauto,nodev")}, "/home", "-", "no /etc/fstab:2 has noauto"},
		{"noauto, and mounted by hand", map[string]string{table: root + home("rw,nodev"), fstab: rootfs + homeLine("noauto,nodev")}, "/home", "yes xfs is mounted", "-"},

		{"two mounts on one point", map[string]string{table: root + "2 1 253:1 / /tmp rw,nodev - ext4 /dev/sdb1 rw\n3 2 0:9 / /tmp rw - tmpfs tmpfs rw\n", fstab: rootfs}, "/tmp nodev", "no tmpfs is mounted at /tmp now without", "-"},
		{"hidden by a mount above it", map[string]string{table: root + "2 1 253:1 / /var/log rw,nodev - ext4 /dev/sdb1 rw\n3 1 0:9 / /var rw - tmpfs tmpfs rw\n", fstab: rootfs}, "/var/log nodev", "no nothing is mounted at /var/log now", "-"},
		{"a mount below it is not one of it", map[string]string{table: root + "2 1 253:1 / /home/alice rw,nodev - ext4 /dev/sdb1 rw\n", fstab: rootfs + "/dev/sdb1 /home/alice ext4 nodev 0 0\n"}, "/home", "no nothing is mounted at /home now", "no nothing sets up"},
		{"a bind mount of the same file system", map[string]string{table: root + "2 1 253:0 /srv/home /home rw,nodev - xfs /dev/mapper/rl-root rw\n", fstab: rootfs + "/srv/home /home none bind,nodev 0 0\n"}, "/home",
			"no what is mounted at /home now is a part of the file system of /", "no /etc/fstab:2 mounts a part of"},
		{"the option of a bind mount", map[string]string{table: root + "2 1 253:0 /srv/home /home rw,nodev - xfs /dev/mapper/rl-root rw\n", fstab: rootfs + "/srv/home /home none bind,nodev 0 0\n"}, "/home nodev", "yes xfs is mounted", "yes /etc/fstab:2"},
		{"a bind mount of another file system", map[string]string{table: root + "2 1 253:1 / /data rw,nodev - xfs /dev/sdb1 rw\n3 1 253:1 /home /home rw,nodev - xfs /dev/sdb1 rw\n", fstab: rootfs + "/data/home /home none bind 0 0\n"}, "/home", "yes xfs is mounted", "no /etc/fstab:2 mounts a part of"},
		{"a bind mount of a disk with the option", map[string]string{table: root + data + "3 1 253:1 /home /home rw,nodev - xfs /dev/sdb1 rw\n", fstab: rootfs + "/dev/sdb1 /data xfs nodev 0 0\n/data/home /home none bind 0 0\n"}, "/home nodev", "yes xfs is mounted", "yes /etc/fstab:3 is a bind mount of what /etc/fstab:2 has nodev"},
		{"a bind mount of a disk is of its own", map[string]string{table: root + data + "3 1 253:1 /home /home rw,nodev - xfs /dev/sdb1 rw\n", fstab: rootfs + "/dev/sdb1 /data xfs nodev 0 0\n/data/home /home none bind 0 0\n"}, "/home", "yes xfs is mounted", "yes /etc/fstab:3 mounts a file system"},
		{"a bind mount of a disk that something else mounts", map[string]string{table: root + data + "3 1 253:1 /home /home rw,nodev - xfs /dev/sdb1 rw\n", fstab: rootfs + "/data/home /home none bind 0 0\n"}, "/home nodev", "yes xfs is mounted", "no /etc/fstab:2 is a bind mount of what /etc/fstab:1 mounts without nodev"},
		{"a bind mount with other options than its source", map[string]string{table: root + data + "3 1 253:1 /home /home rw,nodev - xfs /dev/sdb1 rw\n", fstab: rootfs + "/dev/sdb1 /data xfs nodev 0 0\n/data/home /home none bind,ro 0 0\n"}, "/home nodev", "? /etc/fstab:3 has other options and not nodev", "? /etc/fstab:3 has other options and not nodev"},
		{"a bind mount that was remounted", map[string]string{table: root + "2 1 253:0 /srv/home /home rw,nodev - xfs /dev/mapper/rl-root rw\n", fstab: rootfs + "/srv/home /home none bind 0 0\n"}, "/home nodev", "no xfs is mounted at /home now with nodev, but not after the next mount: /etc/fstab:2 is a bind mount of what /etc/fstab:1 mounts without nodev", "no /etc/fstab:2"},
		{"a bind mount of itself", map[string]string{table: root, fstab: rootfs + "/home /home none bind 0 0\n"}, "/home nodev", "-", "? /etc/fstab:2 is a bind mount"},
		{"/var/tmp is a bind mount of /tmp", map[string]string{table: root, fstab: rootfs + "tmpfs /tmp tmpfs nodev 0 0\n/tmp /var/tmp none rw,nodev,bind 0 0\n"}, "/var/tmp", "-", "yes /etc/fstab:3 mounts a file system"},
		{"a subvolume of a disk by another name", map[string]string{table: "1 0 0:30 /root / rw - btrfs /dev/sda2 rw\n2 1 0:31 / /home rw - btrfs /dev/sdb1 rw\n", fstab: "/dev/sda2 / btrfs subvol=root 0 0\nUUID=a /home btrfs subvol=home 0 0\n"}, "/home", "yes btrfs is mounted", "? /etc/fstab:2 may be a subvolume"},
		{"two disks with Btrfs", map[string]string{table: root, fstab: "UUID=b / btrfs defaults 0 0\nUUID=a /home btrfs defaults 0 0\n"}, "/home", "-", "yes /etc/fstab:2 mounts a file system"},
		{"a bind mount from further above", map[string]string{table: root + "2 1 253:1 / /var/log rw - xfs /dev/sdb1 rw\n3 2 253:0 /srv/audit /var/log/audit rw - xfs /dev/mapper/rl-root rw\n", fstab: rootfs}, "/var/log/audit", "no what is mounted at /var/log/audit now is a part of the file system of /", "-"},
		{"a mount whose name begins with a no-break space", map[string]string{table: root + "2 1 253:1 / /tmp rw - ext4 /dev/sdb1 rw\n3 2 0:60 / /tmp/\u00a0x rw,nosuid,nodev - fuse.x x rw\n", fstab: rootfs}, "/tmp nodev", "no ext4 is mounted at /tmp now without nodev", "-"},
		{"a subvolume", map[string]string{table: "1 0 0:30 /root / rw - btrfs /dev/sda2 rw\n2 1 0:30 /home /home rw,nodev - btrfs /dev/sda2 rw\n", fstab: "UUID=a / btrfs subvol=root 0 0\nUUID=a /home btrfs subvol=home,nodev 0 0\n"}, "/home",
			"no what is mounted at /home now is a part", "no /etc/fstab:2 mounts a part of the file system"},
		{"the options of a subvolume", map[string]string{table: "1 0 0:30 /root / rw - btrfs /dev/sda2 rw\n2 1 0:30 /home /home rw,nodev - btrfs /dev/sda2 rw\n", fstab: "UUID=a / btrfs subvol=root 0 0\nUUID=a /home btrfs subvol=home,nodev 0 0\n"}, "/home nodev", "yes btrfs", "yes /etc/fstab:2"},

		{"a link", map[string]string{table: root + "2 1 253:1 / /var/home rw,nodev - xfs /dev/sdb1 rw\n", fstab: rootfs + "/dev/sdb1 /var/home xfs nodev 0 0\n", "/home": "\x00var/home", "/var/home/x": ""}, "/home nodev", "yes xfs is mounted at /var/home now", "yes /etc/fstab:2"},
		{"a link to what is not there", map[string]string{table: root, fstab: rootfs + "/dev/sdb1 /var/home xfs nodev 0 0\n", "/home": "\x00var/home"}, "/home nodev", "-", "yes /etc/fstab:2"},
		{"a line that has the link", map[string]string{table: root + "2 1 253:1 / /var/home rw,nodev - xfs /dev/sdb1 rw\n", fstab: rootfs + "/dev/sdb1 /home xfs defaults 0 0\n", "/home": "\x00/var/home"}, "/home nodev", "no xfs is mounted at /var/home now with nodev, but not after", "no /etc/fstab:2"},
		{"a link to itself", map[string]string{table: root, fstab: rootfs, "/home": "\x00/home"}, "/home", "? where /home is cannot be told", "? where /home is cannot be told"},

		{"an automount that was not used", map[string]string{table: root + "2 1 0:9 / /home rw - autofs systemd-1 rw\n", fstab: rootfs + homeLine("nodev,noauto,x-systemd.automount")}, "/home nodev", "yes /etc/fstab:2", "yes /etc/fstab:2"},
		{"an automount without the option", map[string]string{table: root + "2 1 0:9 / /home rw - autofs systemd-1 rw\n", fstab: rootfs + homeLine("noauto,x-systemd.automount")}, "/home nodev", "no /etc/fstab:2", "no /etc/fstab:2"},
		{"an automount that something else has", map[string]string{table: root + "2 1 0:9 / /home rw - autofs auto.home rw\n", fstab: rootfs}, "/home nodev", "? /home is an automount point", "-"},
		{"an automount that was used", map[string]string{table: root + "2 1 0:9 / /home rw - autofs auto.home rw\n3 2 0:10 / /home rw,nodev - nfs4 nas:/home rw\n", fstab: rootfs}, "/home nodev", "yes nfs4 is mounted", "-"},

		{"a link to below an automount point", map[string]string{table: root + "2 1 0:9 / /nfs rw - autofs auto.nfs rw\n", fstab: rootfs, "/home": "\x00/nfs/home"}, "/home", "? where /home is cannot be told: /nfs is an automount point", "-"},
		{"a link to what an automount point has mounted", map[string]string{table: root + "2 1 0:9 / /nfs rw - autofs auto.nfs rw\n3 2 0:10 / /nfs/home rw,nodev - nfs4 nas:/home rw\n", fstab: rootfs, "/home": "\x00/nfs/home"}, "/home nodev", "yes nfs4 is mounted at /nfs/home now with nodev", "-"},

		{"tmp.mount as installed", map[string]string{table: root, fstab: rootfs}, "/tmp", "no nothing is mounted", "no nothing sets up"},
		{"tmp.mount enabled", map[string]string{table: root, fstab: rootfs, wants + "tmp.mount": "\x00" + lib + "tmp.mount"}, "/tmp nodev", "-", "yes " + lib + "tmp.mount:25 has nodev"},
		{"tmp.mount enabled, without noexec", map[string]string{table: root, fstab: rootfs, wants + "tmp.mount": "\x00" + lib + "tmp.mount"}, "/tmp noexec", "-", "no " + lib + "tmp.mount:25 mounts it without noexec"},
		{"tmp.mount enabled, and /tmp is a link", map[string]string{table: root, fstab: rootfs, wants + "tmp.mount": "\x00" + lib + "tmp.mount", "/tmp": "\x00/var/x"}, "/tmp", "-", "? " + lib + "tmp.mount:"},
		{"tmp.mount enabled, and masked", map[string]string{table: root, fstab: rootfs, wants + "tmp.mount": "\x00" + lib + "tmp.mount", etc + "tmp.mount": mask}, "/tmp", "-", "no tmp.mount is masked, so it mounts nothing"},
		{"a unit of the administrator", map[string]string{table: root, fstab: rootfs, wants + "tmp.mount": "\x00" + etc + "tmp.mount", etc + "tmp.mount": "[Mount]\nWhat=tmpfs\nWhere=/tmp\nType=tmpfs\nOptions=noexec\n"}, "/tmp noexec", "-", "yes " + etc + "tmp.mount:5"},
		{"a unit of the administrator with a condition", map[string]string{table: root, fstab: rootfs, wants + "tmp.mount": "\x00" + etc + "tmp.mount", etc + "tmp.mount": "[Unit]\nConditionHost=x\n[Mount]\nWhat=tmpfs\nWhere=/tmp\nOptions=noexec\n"}, "/tmp noexec", "-", "? " + etc + "tmp.mount:2: whether the condition"},
		{"a unit of the administrator that is not enabled", map[string]string{table: root, fstab: rootfs, etc + "tmp.mount": "[Mount]\nWhat=tmpfs\nWhere=/tmp\nOptions=noexec\n"}, "/tmp noexec", "-", "no nothing sets up"},
		{"a unit in /etc comes before the line", map[string]string{table: root, fstab: rootfs + "tmpfs /tmp tmpfs noexec 0 0\n", etc + "tmp.mount": "[Mount]\nWhat=tmpfs\nWhere=/tmp\nOptions=nodev\n"}, "/tmp noexec", "-", "no " + etc + "tmp.mount:4"},
		{"the line comes before the unit of the package", map[string]string{table: root, fstab: rootfs + "tmpfs /tmp tmpfs noexec 0 0\n"}, "/tmp nodev", "-", "no /etc/fstab:2"},
		{"the line of a masked unit", map[string]string{table: root + "2 1 0:9 / /tmp rw,nodev - tmpfs tmpfs rw\n", fstab: rootfs + "tmpfs /tmp tmpfs nodev 0 0\n", etc + "tmp.mount": mask}, "/tmp nodev", "no tmpfs is mounted at /tmp now with nodev, but not after the next mount: tmp.mount is masked", "no tmp.mount is masked, so /etc/fstab:2 mounts nothing"},
		{"a drop-in for the line", map[string]string{table: root, fstab: rootfs + "tmpfs /tmp tmpfs nodev 0 0\n", etc + "tmp.mount.d/x.conf": "[Mount]\nOptions=noexec\n"}, "/tmp nodev", "-", "no " + etc + "tmp.mount.d/x.conf:2 mounts it without nodev"},
		{"a drop-in with the option", map[string]string{table: root, fstab: rootfs + homeLine("defaults"), etc + "home.mount.d/x.conf": "[Mount]\nOptions=nodev\n"}, "/home nodev", "-", "yes " + etc + "home.mount.d/x.conf:2 has nodev"},
		{"a unit whose name is escaped", map[string]string{table: root, fstab: rootfs, wants + "var-log-audit.mount": "\x00" + etc + "var-log-audit.mount", etc + "var-log-audit.mount": "[Mount]\nWhat=/dev/sdb1\nWhere=/var/log/audit\nType=xfs\nOptions=nodev\n"}, "/var/log/audit nodev", "-", "yes " + etc},
		{"an automount unit", map[string]string{table: root, fstab: rootfs, wants + "home.automount": "\x00" + etc + "home.automount", etc + "home.automount": "[Automount]\nWhere=/home\n", etc + "home.mount": "[Mount]\nWhat=/dev/sdb1\nWhere=/home\nOptions=nodev\n"}, "/home nodev", "-", "yes " + etc + "home.mount:4"},

		{"tmp.mount for a target that no boot is known to start", map[string]string{table: root, fstab: rootfs, etc + "foo.target.wants/tmp.mount": "\x00" + lib + "tmp.mount"}, "/tmp", "-", "? " + etc + "foo.target.wants/tmp.mount: whether a boot starts foo.target is not known"},
		{"tmp.mount of a package that /etc takes out of the target", map[string]string{table: root, fstab: rootfs, lib + "local-fs.target.wants/tmp.mount": "\x00../tmp.mount", wants + "tmp.mount": mask}, "/tmp", "-", "no nothing sets up"},

		{"a path whose unit has a name that no file can have", map[string]string{table: root + "2 1 253:1 / /audit/" + long + " rw,nodev - xfs /dev/sdb1 rw\n", fstab: rootfs + "/dev/sdb1 /audit/" + long + " xfs nodev 0 0\n",
			"/etc/audit/auditd.conf": "log_file = /audit/" + long + "/a.log\n"}, auditdLog, "yes xfs is mounted", "yes /etc/fstab:2 mounts a file system"},
		{"a drop-in for all units of a directory, and a long path", map[string]string{table: root, fstab: rootfs + "/dev/sdb1 /audit/" + long + " xfs nodev 0 0\n", etc + "audit-.mount.d/x.conf": "[Mount]\nOptions=ro\n",
			"/etc/audit/auditd.conf": "log_file = /audit/" + long + "/a.log\n"}, auditdLog + " nodev", "-", "no " + etc + "audit-.mount.d/x.conf:2 mounts it without nodev"},

		{"/dev/shm in a line", map[string]string{table: root, fstab: rootfs + "tmpfs /dev/shm tmpfs defaults 0 0\n"}, "/dev/shm nodev", "-", "no /etc/fstab:2"},
		{"/dev/shm with noexec in a line", map[string]string{table: root, fstab: rootfs + "tmpfs /dev/shm tmpfs defaults,noexec 0 0\n"}, "/dev/shm noexec", "-", "yes /etc/fstab:2"},

		{"the directory of the audit log", map[string]string{table: root + "2 1 253:1 / /var/log/audit rw - ext4 /dev/sdb1 rw\n", fstab: rootfs, "/etc/audit/auditd.conf": "log_format = ENRICHED\nlog_file = /srv/audit/a.log\n"}, auditdLog, "no nothing is mounted at /srv/audit now", "no nothing sets up a file system for /srv/audit"},
		{"the audit log in the root directory", map[string]string{table: root, fstab: rootfs, "/etc/audit/auditd.conf": "log_file = /a.log\n"}, auditdLog, "no the audit log is in /, with other files", "no the audit log is in /"},
		{"the audit log beside the other logs", map[string]string{table: root + "2 1 253:1 / /var/log rw - ext4 /dev/sdb1 rw\n", fstab: rootfs + "/dev/sdb1 /var/log ext4 defaults 0 0\n", "/etc/audit/auditd.conf": "log_file = /var/log/a.log\n"}, auditdLog, "no the audit log is in /var/log", "no the audit log is in /var/log"},
		{"the audit log in a directory of another file system", map[string]string{table: root + "2 1 253:1 / /audit rw - ext4 /dev/sdb1 rw\n", fstab: rootfs + "/dev/sdb1 /audit ext4 defaults 0 0\n", "/etc/audit/auditd.conf": "log_file = /audit/log/a.log\n"}, auditdLog, "? the audit log is in /audit/log on the file system of /audit", "? the audit log is in /audit/log on the file system of /audit"},
		{"a directory that is a link to the root", map[string]string{table: root, fstab: rootfs, "/home": "\x00/"}, "/home", "no it is the root", "no it is the root"},
		{"a log_file that is no path", map[string]string{table: root, fstab: rootfs, "/etc/audit/auditd.conf": "log_file = a.log\n"}, auditdLog, "? where auditd is cannot be told", "? where auditd is cannot be told"},
	} {
		for _, live := range []bool{true, false} {
			want := tt.root
			if live {
				want = tt.live
			}
			if want == "-" {
				continue
			}
			m, f := mountFacts(t, mountsHost(t, tt.files), live)
			got := answer(m, f, tt.key)
			if !strings.HasPrefix(got, want) && (!strings.HasPrefix(want, "? ") || !strings.HasPrefix(got, "? ") || !strings.Contains(got, want[2:])) {
				t.Errorf("%s, live %v: %s: %s\nwant %s", tt.name, live, tt.key, got, want)
			}
		}
	}
}

// Without the configuration, a running host has what is mounted now, and that is not enough: a line may take the option away.
func TestMountsUnreadable(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		file      string
		live      bool
		key, want string
	}{
		{"/etc/fstab", false, "/home", "? "},
		{"/etc/fstab", true, "/home nodev", "? "},
		{"/etc/systemd/system", true, "/home nodev", "? "},
		{"/etc/systemd/system/home.mount", false, "/home nodev", "? the unit of /etc/fstab:2 cannot be read: permission denied"},
		{"/etc/audit/auditd.conf", true, "auditd", "? where auditd is"},
		{"/etc/audit/auditd.conf", true, "/var/log/audit", "yes "},
		{"/var/log", false, "/var/log/audit nodev", "? where /var/log/audit is"},
	} {
		m := mountsHost(t, map[string]string{"/etc/audit/auditd.conf": "", "/etc/systemd/system/home.mount": "[Mount]\nOptions=nodev\n", "/home/x": ""}).SetError(tt.file, fs.ErrPermission)
		got, f := mountFacts(t, m, tt.live)
		if a := answer(got, f, tt.key); !strings.HasPrefix(a, tt.want) {
			t.Errorf("%s, live %v: %s: %s", tt.file, tt.live, tt.key, a)
		}
		if partial := slices.Contains(f.Partial, "entries"); partial != (strings.HasPrefix(tt.file, "/etc/fstab") || strings.HasPrefix(tt.file, "/etc/systemd/")) {
			t.Errorf("%s: partial %v", tt.file, f.Partial)
		}
	}
	// A line with its fields in the wrong order has the address of a share where the name of its unit comes from.
	bad := "/mnt/x //bob:PLANTED@files/" + strings.Repeat("a", 200) + " cifs defaults 0 0\n"
	unit := mountUnitName(strings.Fields(bad)[1])
	for _, name := range []string{"/etc/systemd/system/" + unit, "/etc/systemd/system/" + unit + ".d"} {
		_, f := mountFacts(t, mountsHost(t, map[string]string{"/etc/fstab": bad}).SetError(name, fs.ErrPermission), false)
		if got := strings.Join(f.Skipped, " "); strings.Contains(got, "PLANTED") || !strings.Contains(got, "the unit of /etc/fstab:1 cannot be read") {
			t.Errorf("%s: %s", name[:40], got)
		}
	}
	// What is not mounted now is not, whatever a boot does.
	m := mountsHost(t, map[string]string{"/proc/1/mountinfo": "1 0 253:0 / / rw - xfs /dev/sda1 rw\n"}).SetError("/etc/fstab", fs.ErrPermission)
	got, f := mountFacts(t, m, true)
	if a := answer(got, f, "/home nodev"); !strings.HasPrefix(a, "no nothing is mounted") {
		t.Error(a)
	}
}

// vmsctl in a unit with PrivateTmp=yes has its own /tmp and /var/tmp; the host's are those of the first process.
func TestMountsOfTheHost(t *testing.T) {
	t.Parallel()
	const root = "1 0 253:0 / / rw - xfs /dev/sda1 rw\n"
	const private = "10 0 253:0 / / rw - xfs /dev/sda1 rw\n11 10 253:0 /tmp/systemd-private-0a-vmsctl.service-x/tmp /tmp rw,nodev - xfs /dev/sda1 rw\n"
	const container = "20 0 0:50 / / rw - overlay overlay rw\n21 20 0:51 / /tmp rw,nodev - tmpfs tmpfs rw\n"
	run := func(own, first string) (string, error) {
		h := mountsHost(t, map[string]string{"/proc/self/mountinfo": own, "/proc/1/mountinfo": first, "/etc/fstab": ""})
		if first == "" {
			h.SetError("/proc/1/mountinfo", fs.ErrPermission)
		}
		f, err := mountsCollector{}.Collect(context.Background(), hostfs.NewTestHost(h, nil, true))
		if err != nil {
			return "", err
		}
		return answer(f.Value.(*Mounts), f, "/tmp nodev"), nil
	}
	if got, err := run(private, root); err != nil || !strings.HasPrefix(got, "no nothing is mounted") {
		t.Errorf("in a unit: %s, %v", got, err)
	}
	if got, err := run(private, ""); err == nil || !strings.Contains(err.Error(), "run it as root") {
		t.Errorf("where /proc hides the first process: %s, %v", got, err)
	}
	if got, err := run(container, root); err != nil || !strings.HasPrefix(got, "yes tmpfs") {
		t.Errorf("in a container that sees the host's processes: %s, %v", got, err)
	}
}

// stuckFS is a host with a share whose server does not answer: looking at its mount point fails, after a long wait on a real one.
type stuckFS struct {
	*hostfs.MemFS
	at string
}

func (s stuckFS) Lstat(name string) (hostfs.FileInfo, error) {
	if name == s.at || strings.HasPrefix(name, s.at+"/") {
		return hostfs.FileInfo{}, fmt.Errorf("lstat %s: %w", name, context.DeadlineExceeded)
	}
	return s.MemFS.Lstat(name)
}

func TestMountsWithoutAnAnswer(t *testing.T) {
	t.Parallel()
	const table = "1 0 253:0 / / rw - xfs /dev/sda1 rw\n2 1 0:50 / /home rw,nodev - nfs4 nas:/home rw\n"
	m := stuckFS{mountsHost(t, map[string]string{"/proc/1/mountinfo": table, "/etc/fstab": ""}), "/home"}
	f, err := mountsCollector{}.Collect(context.Background(), hostfs.NewTestHost(m, nil, true))
	if err != nil {
		t.Fatal(err)
	}
	if got := answer(f.Value.(*Mounts), f, "/home nodev"); !strings.HasPrefix(got, "yes nfs4 is mounted at /home now") || len(f.Unknown) != 0 {
		t.Errorf("%s, unknown %v", got, f.Unknown)
	}
}

func TestMountEntries(t *testing.T) {
	t.Parallel()
	const fstab = `/dev/mapper/rl-root / xfs defaults 0 0
UUID=aaaa /boot xfs nodev 0 0
nas:/export /data nfs4 nodev,noauto 0 0
nas:/other /other auto defaults 0 0
//files/share /share cifs password=hunter2 0 0
/dev/sr0 /cd auto ro,noauto 0 0
/dev/sdb1 /media/stick vfat noauto,nosuid 0 0
UUID=cccc /mnt/usb vfat noauto 0 0
UUID=dddd /srv/data ext4 defaults 0 0
UUID=eeee /mnt/gone ext4 defaults 0 0
/dev/mapper/luks-1 /mnt/crypt ext4 defaults 0 0
/dev/mapper/rl-data /mnt/data ext4 defaults 0 0
/dev/mmcblk0p1 /mnt/card vfat defaults 0 0
LABEL=/data /data ext4 defaults 0 0
tmpfs /scratch tmpfs defaults 0 0
/dev/sr0 /opt/cdrom iso9660 ro,noauto 0 0
UUID=cccc /home vfat defaults 0 0
UUID=cccc /srv vfat defaults 0 0
/dev/pts /srv/chroot/dev/pts none bind 0 0
/dev/shm /srv/chroot/dev/shm none rw,bind 0 0
`
	disks := map[string]string{
		"/etc/fstab":        fstab,
		"/proc/1/mountinfo": "1 0 253:0 / / rw - xfs /dev/mapper/rl-root rw\n2 1 0:9 / /nfs rw,nosuid - nfs4 nas:/a rw\n3 1 8:1 / /old rw - ext4 /dev/sdz1 rw\n4 3 8:2 / /old rw,nodev - ext4 /dev/sdy1 rw\n",
		"/sys/devices/pci0000:00/usb1/1-1/host0/block/sdc/removable": "0\n", "/sys/devices/pci0000:00/usb1/1-1/host0/block/sdc/sdc1/partition": "1\n",
		"/sys/devices/pci0000:00/ata1/block/sdd/removable": "0\n", "/sys/devices/pci0000:00/ata1/block/sdd/sdd1/partition": "1\n",
		"/sys/devices/virtual/block/dm-5/removable": "0\n", "/sys/devices/virtual/block/dm-5/slaves/sdc1": "\x00../../../../pci0000:00/usb1/1-1/host0/block/sdc/sdc1",
		"/sys/devices/virtual/block/dm-6/removable": "0\n", "/sys/devices/virtual/block/dm-6/slaves/sdd1": "\x00../../../../pci0000:00/ata1/block/sdd/sdd1",
		"/sys/class/block/sdc1": "\x00../../devices/pci0000:00/usb1/1-1/host0/block/sdc/sdc1", "/sys/class/block/sdd1": "\x00../../devices/pci0000:00/ata1/block/sdd/sdd1",
		"/sys/class/block/dm-5": "\x00../../devices/virtual/block/dm-5", "/sys/class/block/dm-6": "\x00../../devices/virtual/block/dm-6",
		"/dev/disk/by-label/data": "\x00../../sdd1", "/dev/disk/by-uuid/cccc": "\x00../../sdc1", "/dev/disk/by-uuid/dddd": "\x00../../sdd1", "/dev/sdc1": "", "/dev/sdd1": "", "/dev/dm-5": "", "/dev/dm-6": "",
		"/sys/devices/mmc0/mmc0:0001/block/mmcblk0/removable": "0\n", "/sys/devices/mmc0/mmc0:0001/block/mmcblk0/mmcblk0p1/partition": "1\n", "/sys/devices/mmc0/mmc0:0001/type": "SD\n",
		"/sys/devices/mmc0/mmc0:0001/block/mmcblk0/device": "\x00../../../mmc0:0001", "/sys/class/block/mmcblk0p1": "\x00../../devices/mmc0/mmc0:0001/block/mmcblk0/mmcblk0p1", "/dev/mmcblk0p1": "",
		"/dev/mapper/luks-1": "\x00../dm-5", "/dev/mapper/rl-data": "\x00../dm-6",
	}
	for _, live := range []bool{true, false} {
		m, f := mountFacts(t, mountsHost(t, disks), live)
		if !slices.IsSortedFunc(m.Entries, func(a, b MountEntry) int { return strings.Compare(a.Path, b.Path) }) {
			t.Errorf("not in the order of the paths: %v", m.Entries)
		}
		var got []string
		for _, e := range m.Entries {
			got = append(got, fmt.Sprintf("%s %s %s %v %v", strings.TrimPrefix(e.Source, "/etc/fstab:"), e.Path, e.Type, e.Kinds, e.Options))
		}
		slices.Sort(got)
		want := []string{
			"1 / xfs [partition] []", "2 /boot xfs [partition] [nodev]", "3 /data nfs4 [nfs] [nodev]", "4 /other auto [nfs] []", "6 /cd auto [partition removable] []",
			"7 /media/stick vfat [partition removable] [nosuid]", "10 /mnt/gone ext4 [partition maybe-removable] []",
			"14 /data ext4 [partition maybe-removable] []", "16 /opt/cdrom iso9660 [partition removable] []", "17 /home vfat [partition] []",
		}
		if live {
			want = append(want, "8 /mnt/usb vfat [partition removable] []", "9 /srv/data ext4 [partition] []", "11 /mnt/crypt ext4 [partition removable] []", "12 /mnt/data ext4 [partition] []", "18 /srv vfat [partition removable] []",
				"mounted / xfs [partition] []", "mounted /nfs nfs4 [nfs] [nosuid]", "mounted /old ext4 [partition] []", "mounted /old ext4 [partition] [nodev]", "13 /mnt/card vfat [partition removable] []")
		} else {
			want = append(want, "8 /mnt/usb vfat [partition maybe-removable] []", "9 /srv/data ext4 [partition maybe-removable] []", "11 /mnt/crypt ext4 [partition maybe-removable] []", "12 /mnt/data ext4 [partition] []", "13 /mnt/card vfat [partition maybe-removable] []", "18 /srv vfat [partition maybe-removable] []")
		}
		slices.Sort(want)
		if g, w := strings.Join(got, "\n"), strings.Join(want, "\n"); g != w || len(f.Partial) != 0 {
			t.Errorf("live %v, partial %v: got\n%s\nwant\n%s", live, f.Partial, g, w)
		}
	}
}

func TestMountsOfAnImage(t *testing.T) {
	t.Parallel()
	h := hostfs.NewTestHost(mountsHost(t, nil), nil, false)
	h.Image = true
	f, err := mountsCollector{}.Collect(context.Background(), h)
	if err != nil {
		t.Fatal(err)
	}
	if m := f.Value.(*Mounts); len(m.Entries)+len(m.Options)+len(m.Separate) != 0 {
		t.Errorf("%+v", m)
	}
}

func FuzzMountsFstab(f *testing.F) {
	fuzzCollector(f, mountsCollector{}, "/etc/fstab", "mounts/rocky-9")
}
func FuzzMountsUnit(f *testing.F) {
	fuzzCollector(f, mountsCollector{}, "/usr/lib/systemd/system/tmp.mount", "mounts/rocky-9")
}
func FuzzMountsTable(f *testing.F) {
	table := loadTree(f, "mounts/rocky-9")["/proc/1/mountinfo"]
	f.Add([]byte(table))
	f.Fuzz(func(_ *testing.T, data []byte) {
		h := hostfs.NewMemFS().AddFile("/proc/self/mountinfo", string(data), 0o444, 0, 0).AddFile("/proc/1/mountinfo", string(data), 0o444, 0, 0)
		_, _ = mountsCollector{}.Collect(context.Background(), hostfs.NewTestHost(h, nil, true))
	})
}
