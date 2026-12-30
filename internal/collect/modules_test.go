package collect

import (
	"context"
	"encoding/json"
	"io/fs"
	"strings"
	"testing"

	"github.com/with-developer/vmsctl/internal/hostfs"
)

func TestModules(t *testing.T) {
	t.Parallel()
	const (
		blocked = "install usb-storage /bin/false\nblacklist usb-storage\n"
		conf    = "/etc/modprobe.d/usb-storage.conf"
		none    = " | no line of modprobe.d has install for usb-storage"
		allowed = "no | no line of modprobe.d has blacklist for usb-storage"
	)
	tests := []struct {
		name               string
		changes            map[string]string
		install, blacklist string
	}{
		{"stock", nil, none, allowed},
		{"blocked", map[string]string{conf: blocked}, "/bin/false | " + conf + ":1", "yes | " + conf + ":2"},
		{"an underscore, blanks and /usr/bin", map[string]string{conf: "\t install \t usb_storage   /usr/bin/true \n  blacklist\tusb_storage"}, "/bin/true | " + conf + ":1", "yes | " + conf + ":2"},
		{"comments", map[string]string{conf: "#install usb-storage /bin/false\n# blacklist usb-storage\n"}, none, allowed},
		{"a comment that goes on", map[string]string{conf: "# x \\\ninstall usb-storage /bin/false\n"}, none, allowed},
		{"a line that goes on", map[string]string{conf: "install usb-storage \\\n/bin/false\n"}, "/bin/false | " + conf + ":1", allowed},
		{"a name over two lines", map[string]string{conf: "install usb-sto\\\nrage /bin/x\nblacklist usb-storage\\\nx\n" + blocked}, "another command | " + conf + ":1", "yes | " + conf + ":6"},
		{"a backslash in the name", map[string]string{conf: "install usb\\-storage /bin/x\n" + blocked}, "another command | " + conf + ":1", "yes | " + conf + ":3"},
		{"a comment of the shell", map[string]string{conf: "install usb-storage /bin/false # not here\n"}, "/bin/false | " + conf + ":1", allowed},
		{"another command", map[string]string{conf: "install usb-storage /sbin/modprobe --ignore-install usb-storage\n"}, "another command | " + conf + ":1", allowed},
		{"/bin/false and then the module", map[string]string{conf: "install usb-storage /bin/false; insmod x\n"}, "another command | " + conf + ":1", allowed},
		{"another module", map[string]string{conf: "install usb-storage2 /bin/false\nblacklist usb\n"}, none, allowed},
		{"a file that is not read", map[string]string{"/etc/modprobe.d/usb-storage": blocked, "/etc/modprobe.d/.x.conf": blocked, "/etc/modprobe.conf": blocked, "/etc/modprobe.d/x.conf.bak": blocked}, none, allowed},
		{"a file of aliases", map[string]string{"/etc/modprobe.d/x.alias": blocked}, "/bin/false | /etc/modprobe.d/x.alias:1", "yes | /etc/modprobe.d/x.alias:2"},
		{"an earlier line in the same file", map[string]string{conf: "install usb-storage /bin/x\n" + blocked}, "another command | " + conf + ":1", "yes | " + conf + ":3"},
		{"an earlier file", map[string]string{conf: blocked, "/etc/modprobe.d/a.conf": "install usb-storage /bin/x\n"}, "another command | /etc/modprobe.d/a.conf:1", "yes | " + conf + ":2"},
		{"a later file", map[string]string{conf: blocked, "/etc/modprobe.d/z.conf": "install usb-storage /bin/x\n"}, "/bin/false | " + conf + ":1", "yes | " + conf + ":2"},
		{"an earlier file of a package", map[string]string{conf: blocked, "/usr/lib/modprobe.d/a.conf": "install usb-storage /bin/x\n"}, "another command | /usr/lib/modprobe.d/a.conf:1", "yes | " + conf + ":2"},
		{"an earlier file of a package that says the same", map[string]string{conf: blocked, "/usr/lib/modprobe.d/a.conf": blocked}, "/bin/false | " + conf + ":1", "yes | " + conf + ":2"},
		{"only a file of a package", map[string]string{"/usr/lib/modprobe.d/a.conf": blocked}, "/bin/false | /usr/lib/modprobe.d/a.conf:1", "yes | /usr/lib/modprobe.d/a.conf:2"},
		{"a file that hides one of a package", map[string]string{"/etc/modprobe.d/a.conf": "", "/usr/lib/modprobe.d/a.conf": blocked}, none, allowed},
		{"a link to nothing hides one", map[string]string{"/etc/modprobe.d/a.conf": "\x00/dev/null", "/usr/lib/modprobe.d/a.conf": blocked}, none, allowed},
		{"a link through a link, which only reads like one to nothing", map[string]string{conf: blocked, "/etc/modprobe.d/a.conf": "\x00d/../../../dev/null", "/etc/modprobe.d/d": "\x00/data/a/b/c", "/data/a/b/c/x": "", "/data/dev/null": "install usb-storage /bin/x\n"}, "another command | /etc/modprobe.d/a.conf:1", "yes | " + conf + ":2"},
		{"a link", map[string]string{conf: "\x00../../srv/x", "/srv/x": blocked}, "/bin/false | " + conf + ":1", "yes | " + conf + ":2"},
		{"a pattern before it", map[string]string{conf: "install usb* /bin/x\n" + blocked}, "another command | " + conf + ":1", "yes | " + conf + ":3"},
		{"a pattern with brackets that may load it", map[string]string{conf: "install [t-v]sb_storage /bin/x\n" + blocked}, "another command | " + conf + ":1", "yes | " + conf + ":3"},
		{"a pattern with brackets that may not match", map[string]string{conf: "install [a-b]sb_storage /bin/false\n"}, none, allowed},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, f := collectOf[Modules](t, modulesCollector{}, kernelHost(t, tt.changes), true)
			if got := said(f, "install", "usb-storage", m.Install); got != tt.install {
				t.Errorf("install: got  %s\nwant %s", got, tt.install)
			}
			if got := said(f, "blacklist", "usb-storage", m.Blacklist); got != tt.blacklist {
				t.Errorf("blacklist: got  %s\nwant %s", got, tt.blacklist)
			}
			if got := said(f, "loaded", "usb-storage", m.Loaded); got != "no | /proc/modules" {
				t.Errorf("loaded: %s", got)
			}
		})
	}
}

func TestModulesLoaded(t *testing.T) {
	t.Parallel()
	m, f := collectOf[Modules](t, modulesCollector{}, kernelHost(t, map[string]string{"/proc/modules": "usb_storage 90112 0 - Live 0x0\ncan_raw 1 0 - Live 0x0\n"}), true)
	if m.Loaded["usb-storage"].Value != "yes" || m.Loaded["can"].Value != "no" {
		t.Errorf("%+v", m.Loaded)
	}
	m, f = collectOf[Modules](t, modulesCollector{}, kernelHost(t, map[string]string{"/proc/modules": "\x00"}), true)
	if m.Loaded["can"].Value != "no" || len(f.Unknown) != 0 {
		t.Errorf("a kernel without modules: %+v", f)
	}
	m, f = collectOf[Modules](t, modulesCollector{}, kernelHost(t, nil), false)
	if len(m.Loaded) != 0 || len(f.Unknown) != 0 {
		t.Errorf("a mounted root: %+v", f)
	}
}

func TestModulesThatCannotBeRead(t *testing.T) {
	t.Parallel()
	const conf = "/etc/modprobe.d/x.conf"
	for _, file := range []string{conf, "/etc/modprobe.d", "/usr/lib/modprobe.d"} {
		m, f := collectOf[Modules](t, modulesCollector{}, kernelHost(t, map[string]string{conf: "install can /bin/false\n"}).SetError(file, fs.ErrPermission), true)
		for field, values := range map[string]string{"install": said(f, "install", "can", m.Install), "blacklist": said(f, "blacklist", "can", m.Blacklist)} {
			if !strings.HasPrefix(values, "? ") {
				t.Errorf("%s: %s: %s", file, field, values)
			}
		}
	}
	m, f := collectOf[Modules](t, modulesCollector{}, kernelHost(t, nil).SetError("/proc/modules", fs.ErrPermission), true)
	if got := said(f, "loaded", "can", m.Loaded); !strings.HasPrefix(got, "? ") {
		t.Error(got)
	}
}

func TestModulesHaveNoSecrets(t *testing.T) {
	t.Parallel()
	_, f := collectOf[Modules](t, modulesCollector{}, kernelHost(t, map[string]string{
		"/etc/modprobe.d/x.conf": "install can /bin/x --password hunter2\noptions can key=hunter2\nblacklist hunter2\n",
	}), true)
	if data, err := json.Marshal(f); err != nil || strings.Contains(string(data), "hunter2") {
		t.Errorf("%s %v", data, err)
	}
}

func TestModulesOfImage(t *testing.T) {
	t.Parallel()
	h := hostfs.NewTestHost(kernelHost(t, nil), nil, false)
	h.Image = true
	f, err := modulesCollector{}.Collect(context.Background(), h)
	if m := f.Value.(*Modules); err != nil || len(m.Install)+len(m.Blacklist)+len(m.Loaded) != 0 {
		t.Errorf("%+v %v", f, err)
	}
}

func FuzzModprobe(f *testing.F) {
	f.Add([]byte("install usb-storage /bin/false # x\nblacklist \\\ncan\ninstall [a-z]* x\\\n"))
	fuzzCollector(f, modulesCollector{}, "/usr/lib/modprobe.d/systemd.conf", "kernel/rocky-9")
}
