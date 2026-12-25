package hostfs

import (
	"errors"
	"fmt"
	"io/fs"
	"strings"
	"testing"
)

// flagsOf writes options the way findmnt would show the three.
func flagsOf(o MountOptions) string {
	var out []string
	for _, f := range []struct {
		on   bool
		name string
	}{{o.Nodev, "nodev"}, {o.Nosuid, "nosuid"}, {o.Noexec, "noexec"}, {o.Bind, "bind"}, {o.NoAuto, "noauto"}, {o.Automount, "automount"}} {
		if f.on {
			out = append(out, f.name)
		}
	}
	return strings.Join(out, ",")
}

// What mount(8) of Rocky Linux 9 (util-linux 2.37.4) made of these, as findmnt showed it.
func TestParseMountOptions(t *testing.T) {
	for in, want := range map[string]string{
		"":                               "",
		"defaults":                       "",
		"defaults,nodev,nosuid,noexec":   "nodev,nosuid,noexec",
		"nodev,defaults":                 "nodev",
		"nodev,dev":                      "",
		"dev,nodev":                      "nodev",
		"nosuid,suid,noexec,exec":        "",
		"user":                           "nodev,nosuid,noexec",
		"users,exec":                     "nodev,nosuid",
		"exec,user":                      "nodev,nosuid,noexec",
		"user,nouser":                    "nodev,nosuid,noexec",
		"user=bob":                       "",
		"owner":                          "nodev,nosuid",
		"group,dev":                      "nosuid",
		",nodev,,":                       "nodev",
		"NODEV":                          "",
		"rw, nodev":                      "",
		`context="a,nodev,b",nosuid`:     "nosuid",
		"rw,bind,nosuid":                 "nosuid,bind",
		"rbind":                          "bind",
		"noauto,x-systemd.automount":     "noauto,automount",
		"noauto,auto":                    "",
		"password=nodev,nosuid":          "nosuid",
		"credentials=/root/nodev,noexec": "noexec",
	} {
		if got := flagsOf(ParseMountOptions(in)); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}

func TestReadFstab(t *testing.T) {
	m := NewMemFS().AddFile(Fstab, strings.Join([]string{
		"# /etc/fstab", "",
		"/dev/mapper/rl-root /  xfs defaults 0 0",
		"UUID=2bc8-71e4\t/boot/efi/ vfat umask=0077,shortname=winnt 0 2",
		`LABEL="data" /srv/my\040disk ext4 nodev 0 0`,
		"/dev/mapper/rl-swap none swap defaults 0 0",
		"/swapfile swap swap defaults 0 0",
		"nas.example:/export /data nfs4 nosuid,sec=krb5 0 0",
		"[fe80::1]:/export /six auto defaults 0 0",
		"//files.example/share /share cifs user=bob,password=hunter2,nodev 0 0",
		"bob@host.example:/ /ssh fuse.sshfs noauto,x-systemd.automount 0 0",
		"https://bob:hunter2@dav.example/ /dav auto defaults",
		"/srv/a /srv/b none bind,nodev 0 0",
		"/dev/sdb1 /three ext4",
		"/dev/sdb2 /two",
		"/dev/sdb3",
		"/dev/sdb4 relative ext4 defaults 0 0",
		"//files.example/share /lost user=bob,password=hunter2 0 0",
		`tmpfs /bad\09 tmpfs defaults 0 0`,
		"LABEL=/data /data ext4 defaults 0 0",
		"/dev/disk/by-id/usb-X#1 /usb\u00a0disk vfat defaults 0 0",
		"/dev/sdb5 /dos ext4 nodev\r",
	}, "\n"), 0o644, 0, 0)
	entries, err := ReadFstab(m)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, e := range entries {
		got = append(got, fmt.Sprintf("%s: %s type=%s device=%s nfs=%v %s", strings.TrimPrefix(e.Source, Fstab+":"), e.Path, e.Type, e.Device, e.NFS, flagsOf(e.Options)))
	}
	want := []string{
		"3: / type=xfs device=/dev/mapper/rl-root nfs=false ",
		"4: /boot/efi type=vfat device=UUID=2bc8-71e4 nfs=false ",
		"5: /srv/my disk type=ext4 device=LABEL=data nfs=false nodev",
		"8: /data type=nfs4 device= nfs=true nosuid",
		"9: /six type=auto device= nfs=true ",
		"10: /share type=cifs device= nfs=false nodev",
		"11: /ssh type=fuse.sshfs device= nfs=false noauto,automount",
		"12: /dav type=auto device= nfs=false ",
		"13: /srv/b type=none device= nfs=false nodev,bind",
		"14: /three type=ext4 device=/dev/sdb1 nfs=false ",
		"15: /two type= device=/dev/sdb2 nfs=false ",
		"18: /lost type= device= nfs=false ",
		`19: /bad\09 type=tmpfs device= nfs=false `,
		"20: /data type=ext4 device=LABEL=/data nfs=false ",
		"21: /usb\u00a0disk type=vfat device=/dev/disk/by-id/usb-X#1 nfs=false ",
		"22: /dos type=ext4 device=/dev/sdb5 nfs=false ",
	}
	if g, w := strings.Join(got, "\n"), strings.Join(want, "\n"); g != w {
		t.Errorf("got\n%s\nwant\n%s", g, w)
	}
}

func TestReadFstabMissingOrUnreadable(t *testing.T) {
	if e, err := ReadFstab(NewMemFS()); err != nil || e != nil {
		t.Errorf("no file: %v, %v", e, err)
	}
	if _, err := ReadFstab(NewMemFS().AddFile(Fstab, "", 0o600, 0, 0).SetError(Fstab, fs.ErrPermission)); !errors.Is(err, fs.ErrPermission) {
		t.Errorf("unreadable: %v", err)
	}
}

// The options of a share can have its password, so nothing but the parser reads the file, also under another name.
func TestFstabIsDenied(t *testing.T) {
	m := NewMemFS().AddFile(Fstab, "//h/s /s cifs password=hunter2 0 0\n", 0o644, 0, 0).AddSymlink("/srv/link", Fstab)
	for _, name := range []string{Fstab, "/srv/link"} {
		if _, err := m.ReadFile(name); !errors.Is(err, ErrDenied) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// and the parser gets no other file of the denylist
	if _, err := ReadFstab(NewMemFS().AddFile("/etc/shadow", "root:x /home ext4 nodev\n", 0o600, 0, 0).AddSymlink(Fstab, "/etc/shadow")); !errors.Is(err, ErrDenied) {
		t.Errorf("a link to /etc/shadow: %v", err)
	}
}

// Whatever a line has, a device and a type are only names, and the words of the options stay in the parser.
func FuzzFstab(f *testing.F) {
	for _, seed := range []string{
		"/dev/mapper/rl-root / xfs defaults 0 0\nUUID=a /boot xfs nodev 0 0\n", "//h/s /s cifs credentials=/root/x,password=p@ss 0 0\n",
		`LABEL="a b" /srv/my\040disk ext4 context="a,b",nodev`, "h:/e /d nfs4", `tmpfs /\777 tmpfs`, "//u:p@h/s /lost user=a,pass=b",
	} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		entries, _ := ReadFstab(NewMemFS().AddFile(Fstab, string(data), 0o644, 0, 0))
		for _, e := range entries {
			if !strings.HasPrefix(e.Path, "/") || strings.ContainsAny(e.Type, "=/ ") || strings.HasPrefix(e.Device, "//") || !strings.HasPrefix(e.Source, Fstab+":") {
				t.Errorf("%+v", e)
			}
		}
	})
}
