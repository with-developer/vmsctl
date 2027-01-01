//go:build linux

package hostfs

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

// osFixture builds the tree in a temporary directory used as a mounted root.
type osFixture struct {
	t    *testing.T
	root string
}

func (f osFixture) p(name string) string { return filepath.Join(f.root, name) }

func (f osFixture) parent(name string) {
	if err := os.MkdirAll(filepath.Dir(f.p(name)), 0o755); err != nil {
		f.t.Fatal(err)
	}
}

func (f osFixture) file(name, content string, perm uint32) {
	f.parent(name)
	if err := os.WriteFile(f.p(name), []byte(content), 0o600); err != nil {
		f.t.Fatal(err)
	}
	if err := os.Chmod(f.p(name), modeFromPerm(perm)); err != nil {
		f.t.Fatal(err)
	}
}

func (f osFixture) dir(name string, perm uint32) {
	if err := os.MkdirAll(f.p(name), fs.FileMode(perm)); err != nil {
		f.t.Fatal(err)
	}
}

func (f osFixture) symlink(name, target string) {
	f.parent(name)
	if err := os.Symlink(target, f.p(name)); err != nil {
		f.t.Fatal(err)
	}
}

func (f osFixture) fifo(name string) {
	f.parent(name)
	if err := unix.Mkfifo(f.p(name), 0o644); err != nil {
		f.t.Fatal(err)
	}
}

func (f osFixture) chownLink(name string, uid int64) bool {
	if os.Geteuid() != 0 {
		return false
	}
	if err := os.Lchown(f.p(name), int(uid), int(uid)); err != nil {
		f.t.Fatal(err)
	}
	return true
}

func (f osFixture) fs() FS {
	o, err := newOSFS(f.root)
	if err != nil {
		f.t.Fatal(err)
	}
	f.t.Cleanup(func() { _ = o.close() })
	return o
}

func newOSFixture(t *testing.T) osFixture {
	t.Helper()
	return osFixture{t: t, root: t.TempDir()}
}

func TestOSFSConformance(t *testing.T) {
	testConformance(t, func(t *testing.T) fixture { return newOSFixture(t) })
}

// A hard link gives /etc/shadow a second name outside the denylist; the
// device-and-inode check still refuses it.
func TestOSFSDeniesHardLinkToShadow(t *testing.T) {
	f := newOSFixture(t)
	f.file("/etc/shadow", "root:$6$secret:::", 0o640)
	f.dir("/home/u", 0o755)
	if err := os.Link(f.p("/etc/shadow"), f.p("/home/u/notes")); err != nil {
		t.Fatal(err)
	}
	_, err := f.fs().ReadFile("/home/u/notes")
	checkErr(t, err, ErrDenied)
}

// The same for the configuration of SSSD, which its parser still reads. A host without it, or that keeps it from who scans, can be scanned.
func TestOSFSSSSDConf(t *testing.T) {
	f := newOSFixture(t)
	f.file(SSSDConf, "[domain/a]\nldap_default_authtok = hunter2\n", 0o600)
	f.dir("/home/u", 0o755)
	f.file(SSSDConfDir+"/a.conf", "[domain/a]\nldap_default_authtok = hunter2\n", 0o600)
	f.file("/etc/shadow", "root:$6$secret:::", 0o600)
	for name, to := range map[string]string{"/home/u/notes": SSSDConf, "/home/u/more": SSSDConfDir + "/a.conf", SSSDConfDir + "/b.conf": "/etc/shadow"} {
		if err := os.Link(f.p(to), f.p(name)); err != nil {
			t.Fatal(err)
		}
	}
	fsys := f.fs()
	_, err := fsys.(sensitiveReader).readSSSD(SSSDConfDir + "/b.conf")
	checkErr(t, err, ErrDenied)
	for _, name := range []string{"/home/u/notes", "/home/u/more", SSSDConf} {
		_, err := fsys.ReadFile(name)
		checkErr(t, err, ErrDenied)
	}
	if fi, err := fsys.Stat(SSSDConf); err != nil || fi.Perm() != 0o600 {
		t.Errorf("its mode: %v, %v", fi.Perm(), err)
	}
	if _, err := fsys.(sensitiveReader).readSSSD(SSSDConf); err != nil {
		t.Errorf("the parser: %v", err)
	}

	for name, setup := range map[string]func(f osFixture){
		"no SSSD":             func(osFixture) {},
		"a file in its place": func(f osFixture) { f.file("/etc/sssd", "", 0o600) },
		"a link of another user": func(f osFixture) {
			f.symlink(SSSDConf, "/srv/x")
			f.symlink(SSSDConfDir+"/a.conf", "/srv/x")
			if os.Geteuid() == 0 {
				for _, name := range []string{SSSDConf, SSSDConfDir + "/a.conf"} {
					if err := os.Lchown(f.p(name), 990, 990); err != nil {
						t.Fatal(err)
					}
				}
			}
		},
		"a directory in a place": func(f osFixture) { f.dir(SSSDConf, 0o700) },
		"closed": func(f osFixture) {
			f.file(SSSDConf, "", 0o600)
			if err := os.Chmod(f.p("/etc/sssd"), 0); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.Chmod(f.p("/etc/sssd"), 0o700) })
		},
	} {
		f := newOSFixture(t)
		setup(f)
		fsys, err := newOSFS(f.root)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		_ = fsys.close()
	}
}

// The files of net-snmp in a home directory are for their parser only, and it does not follow a link of the
// user to another file of the denylist.
func TestOSFSSNMPFiles(t *testing.T) {
	f := newOSFixture(t)
	f.file("/etc/shadow", "root:$6$secret:::", 0o640)
	f.file("/srv/u/.snmp/snmpd.conf", "rocommunity public", 0o600)
	fsys := f.fs()
	_, err := fsys.ReadFile("/srv/u/.snmp/snmpd.conf")
	checkErr(t, err, ErrDenied)
	cfg, err := ReadSNMPConfig(fsys, SNMPAgent{Home: "/srv/u"})
	if err != nil || len(cfg.Communities) != 1 {
		t.Errorf("the parser reads %+v, %v", cfg, err)
	}
	if err := os.Link(f.p("/etc/shadow"), f.p("/srv/u/.snmp/snmp.conf")); err != nil {
		t.Fatal(err)
	}
	_, err = fsys.(sensitiveReader).readSNMP("/srv/u/.snmp/snmp.conf")
	checkErr(t, err, ErrDenied)
}

// With fs.protected_hardlinks off, a user can hard-link a file they cannot
// read into their own directory; vmsctl refuses such links.
func TestOSFSDeniesForeignHardLink(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root to create files owned by another user")
	}
	f := newOSFixture(t)
	f.file("/etc/wireguard-like.conf", "PrivateKey = secret", 0o600)
	f.dir("/home/u", 0o755)
	if err := os.Chown(f.p("/home/u"), 1000, 1000); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(f.p("/etc/wireguard-like.conf"), f.p("/home/u/.rhosts")); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(f.p("/etc/wireguard-like.conf"), f.p("/etc/second-name")); err != nil {
		t.Fatal(err)
	}
	fsys := f.fs()
	_, err := fsys.ReadFile("/home/u/.rhosts")
	checkErr(t, err, ErrDenied)
	// A hard link between files of the same owner is ordinary.
	if _, err := fsys.ReadFile("/etc/second-name"); err != nil {
		t.Errorf("same-owner hard link: %v", err)
	}
}

func TestOSFSUnreadableDirectory(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can read any directory")
	}
	f := newOSFixture(t)
	f.file("/secret/file", "x", 0o644)
	if err := os.Chmod(f.p("/secret"), 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(f.p("/secret"), 0o755) })
	fsys := f.fs()
	_, err := fsys.ReadDir("/secret")
	checkErr(t, err, fs.ErrPermission)
	_, err = fsys.ReadFile("/secret/file")
	checkErr(t, err, fs.ErrPermission)
}

func TestOSFSLive(t *testing.T) {
	o, err := newOSFS("/")
	if err != nil {
		t.Fatal(err)
	}
	defer o.close()
	if !o.live {
		t.Fatal("root / is not live")
	}
	if _, err := o.Stat("/proc/self"); err != nil {
		t.Errorf("Stat(/proc/self): %v", err)
	}
	_, err = o.ReadFile("/proc/self/environ")
	checkErr(t, err, ErrDenied)
	if _, err := o.ReadFile("/proc/self/status"); err != nil {
		t.Errorf("ReadFile(/proc/self/status): %v", err)
	}
}

func TestOSFSClose(t *testing.T) {
	f := newOSFixture(t)
	f.file("/etc/marker", "a", 0o644)
	o, err := newOSFS(f.root)
	if err != nil {
		t.Fatal(err)
	}
	if err := o.close(); err != nil {
		t.Fatal(err)
	}
	if err := o.close(); err != nil {
		t.Errorf("second close: %v", err)
	}
	// A closed host never reads through a reused descriptor number.
	other := newOSFixture(t)
	other.file("/etc/marker", "b", 0o644)
	_ = other.fs()
	if _, err := o.ReadFile("/etc/marker"); err == nil {
		t.Error("ReadFile after close succeeded")
	}
}

// /proc/<pid>/root is how one scans a running container: it is a mounted
// root, never the live system, even though it resolves to "/" in some
// namespaces.
func TestOpenProcRootIsNotLive(t *testing.T) {
	h, err := Open("/proc/self/root")
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	if h.Live {
		t.Error("/proc/self/root was treated as the live system")
	}
	if _, err := Open(""); err == nil {
		t.Error("Open(\"\") succeeded")
	}
}

func TestOpen(t *testing.T) {
	h, err := Open("/")
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	if !h.Live || h.Root != "/" {
		t.Errorf("Open(/) = live %v root %q", h.Live, h.Root)
	}
	if _, ok := h.Runner.(execRunner); !ok {
		t.Errorf("Open(/) runner = %T, want execRunner", h.Runner)
	}

	f := newOSFixture(t)
	h2, err := Open(f.root)
	if err != nil {
		t.Fatal(err)
	}
	defer h2.Close()
	if h2.Live {
		t.Error("a mounted root must not be live")
	}
	if _, err := h2.Runner.Run(t.Context(), Command{name: "x"}); !errors.Is(err, ErrUnavailable) {
		t.Errorf("runner on a mounted root: %v, want ErrUnavailable", err)
	}

	if _, err := Open(filepath.Join(f.root, "missing")); err == nil {
		t.Error("Open(missing dir) succeeded")
	}
}

// The ACL is read of the file that a link leads to, also of one that may not be read, and a file without one has none.
func TestReadACL(t *testing.T) {
	f := newOSFixture(t)
	f.file("/home/a/.profile", "", 0o600)
	f.file("/home/a/.bashrc", "", 0o000)
	f.symlink("/home/link", "a")
	data := aclBytes(aclTestEntry{1, 6, aclNoID}, aclTestEntry{aclUser, 6, 1001}, aclTestEntry{aclGroupObj, 4, aclNoID},
		aclTestEntry{aclMask, 6, aclNoID}, aclTestEntry{0x20, 0, aclNoID})
	if err := unix.Setxattr(f.p("/home/a/.bashrc"), "system.posix_acl_access", data, 0); err != nil {
		t.Skipf("no ACLs here: %v", err)
	}
	o := f.fs()
	acl, err := ReadACL(o, "/home/link/.bashrc")
	if err != nil || acl == nil || !acl.Users[1001] || acl.OwningGroup {
		t.Errorf("ACL = %+v, %v; want one that lets 1001 write", acl, err)
	}
	if acl, err := ReadACL(o, "/home/a/.profile"); err != nil || acl != nil {
		t.Errorf("without an ACL: %+v, %v", acl, err)
	}
	if _, err := ReadACL(o, "/home/a/missing"); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("of a missing file: %v", err)
	}
}

// The type is read of the file that a link leads to, and a file without a label has none.
func TestReadLabelType(t *testing.T) {
	f := newOSFixture(t)
	f.file("/bin/x", "", 0o000)
	f.file("/bin/y", "", 0o755)
	f.symlink("/bin/link", "x")
	if err := unix.Setxattr(f.p("/bin/x"), "security.selinux", []byte("system_u:object_r:admin_home_t:s0:c0.c1\x00"), 0); err != nil {
		t.Skipf("no labels here: %v", err)
	}
	o := f.fs()
	for name, want := range map[string]string{"/bin/x": "admin_home_t", "/bin/link": "admin_home_t"} {
		if got, err := ReadLabelType(o, name); err != nil || got != want {
			t.Errorf("%s: %q, %v; want %q", name, got, err, want)
		}
	}
	if got, err := ReadLabelType(o, "/bin/y"); err != nil || got == "admin_home_t" {
		t.Errorf("without that label: %q, %v", got, err)
	}
	if _, err := ReadLabelType(o, "/bin/missing"); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("of a missing file: %v", err)
	}
}
