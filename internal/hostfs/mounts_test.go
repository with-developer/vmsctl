package hostfs

import (
	"fmt"
	"strings"
	"testing"
)

// From a Debian 12 container, with a network share and a bind mount added.
const mountinfoFixture = `596 433 0:69 / / rw,relatime master:179 - overlay overlay rw,lowerdir=/var/lib/docker/overlay2/l/X:/var/lib/docker/overlay2/l/Y,upperdir=/var/lib/docker/overlay2/a/diff,workdir=/var/lib/docker/overlay2/a/work
597 596 0:72 / /proc rw,nosuid,nodev,noexec,relatime - proc proc rw
598 596 0:73 / /dev rw,nosuid - tmpfs tmpfs rw,size=65536k,mode=755
599 598 0:74 / /dev/pts rw,nosuid,noexec,relatime - devpts devpts rw,gid=5,mode=620,ptmxmode=666
600 596 0:75 / /sys ro,nosuid,nodev,noexec,relatime - sysfs sysfs ro
605 596 254:1 /docker/volumes/data /srv/my\040data rw,relatime - ext4 /dev/vda1 rw
606 596 0:80 / /mnt/share rw,relatime - nfs4 server:/export rw,vers=4.2
607 596 0:81 / /scan/img rw,relatime - ext4 /dev/vdb1 rw
608 607 0:82 / /scan/img/proc rw,relatime - proc proc rw
`

func TestParseMountinfo(t *testing.T) {
	tests := []struct {
		root string
		want string
	}{
		{"/", "[{/ overlay overlay} {/proc proc proc} {/dev tmpfs tmpfs} {/dev/pts devpts devpts} {/sys sysfs sysfs} {/srv/my data ext4 /dev/vda1} {/mnt/share nfs4 server:/export} {/scan/img ext4 /dev/vdb1} {/scan/img/proc proc proc}]"},
		// A mounted root sees what is mounted inside it, as target paths.
		{"/scan/img", "[{/ ext4 /dev/vdb1} {/proc proc proc}]"},
		{"/scan", "[{/img ext4 /dev/vdb1} {/img/proc proc proc}]"},
		{"/nowhere", "[]"},
	}
	for _, tt := range tests {
		m, err := ParseMountinfo([]byte(mountinfoFixture), tt.root)
		if err != nil {
			t.Fatal(err)
		}
		got := "["
		for i, m := range m {
			got += strings.Repeat(" ", min(i, 1)) + fmt.Sprintf("{%s %s %s}", m.Path, m.Type, m.Source)
		}
		if got += "]"; got != tt.want {
			t.Errorf("root %s:\n got %s\nwant %s", tt.root, got, tt.want)
		}
	}
	m, _ := ParseMountinfo([]byte(mountinfoFixture), "/scan/img")
	if got := fmt.Sprintf("%+v", m[1]); got != "{Path:/proc Type:proc Source:proc ID:608 Parent:607 Device:0:82 Root:/ Options:[rw relatime] ReadOnly:false}" {
		t.Error(got)
	}
	// A source can be empty, and a name can have what is a space only for Unicode.
	m, err := ParseMountinfo([]byte("1 0 0:1 / /tmp/\u00a0x rw,nodev - tmpfs  rw,size=1k\n"), "/")
	if err != nil || m[0].Path != "/tmp/\u00a0x" || m[0].Source != "" || m[0].Type != "tmpfs" {
		t.Errorf("%+v, %v", m, err)
	}
	for _, bad := range []string{"1 2 3\n", "x 433 0:69 / / rw - overlay overlay\n", "596 433 0:69 / / rw master:179 overlay overlay\n", `1 0 0:1 / /a\04 rw - ext4 x rw` + "\n"} {
		if _, err := ParseMountinfo([]byte(bad), "/"); err == nil {
			t.Errorf("ParseMountinfo(%q) succeeded", bad)
		}
	}
}

// A line longer than the scanner's limit gives the mounts before it and an error.
func TestParseMountinfoErrorKeepsWhatWasParsed(t *testing.T) {
	good := "36 35 98:0 / /mnt1 rw,noatime master:1 - ext3 /dev/root rw,errors=continue\n"
	mounts, err := ParseMountinfo([]byte(good+strings.Repeat("x", 2<<20)+"\n"), "/")
	if err == nil || len(mounts) != 1 {
		t.Errorf("mounts %+v, err %v", mounts, err)
	}
}

// Which mount a path is on: the kernel's own rule, that a later mount on the same point or on a directory above it hides the earlier ones.
func TestMountTable(t *testing.T) {
	line := func(id, parent int, point, typ string) string {
		return fmt.Sprintf("%d %d 0:%d / %s rw - %s x rw\n", id, parent, id, point, typ)
	}
	root := line(1, 0, "/", "xfs")
	for name, tt := range map[string]struct{ table, path, want string }{
		"on the root":                          {root, "/home", "/ xfs"},
		"on its own":                           {root + line(2, 1, "/home", "ext4"), "/home", "/home ext4"},
		"below it":                             {root + line(2, 1, "/home", "ext4"), "/home/u/x", "/home ext4"},
		"only the name begins the same":        {root + line(2, 1, "/home", "ext4"), "/home2", "/ xfs"},
		"two on one point":                     {root + line(2, 1, "/tmp", "ext4") + line(3, 2, "/tmp", "tmpfs"), "/tmp", "/tmp tmpfs"},
		"in another order":                     {line(3, 2, "/tmp", "tmpfs") + line(2, 1, "/tmp", "ext4") + root, "/tmp", "/tmp tmpfs"},
		"one inside another":                   {root + line(2, 1, "/var", "ext4") + line(3, 2, "/var/log", "xfs"), "/var/log/audit", "/var/log xfs"},
		"hidden by a later one above it":       {root + line(2, 1, "/var/log", "xfs") + line(3, 1, "/var", "tmpfs"), "/var/log", "/var tmpfs"},
		"a root that is mounted over the root": {root + line(2, 1, "/home", "ext4") + line(3, 1, "/", "tmpfs"), "/home", "/ tmpfs"},
		"the root is not in the table":         {line(5, 4, "/proc", "proc"), "/home", " "},
		"two that are on each other":           {line(5, 6, "/a", "xfs") + line(6, 5, "/a", "ext4"), "/a", " "},
		"one that is on itself":                {line(1, 1, "/", "rootfs") + line(2, 1, "/home", "ext4"), "/home", "/home ext4"},
	} {
		mounts, err := ParseMountinfo([]byte(tt.table), "/")
		if err != nil {
			t.Fatal(err)
		}
		m, ok := NewMountTable(mounts).Of(tt.path)
		if got := m.Path + " " + m.Type; got != tt.want || ok != (tt.want != " ") {
			t.Errorf("%s: %q %v, want %q", name, got, ok, tt.want)
		}
	}
}
