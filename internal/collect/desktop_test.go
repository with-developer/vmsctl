package collect

import (
	"context"
	"encoding/binary"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/with-developer/vmsctl/internal/hostfs"
)

const (
	idleDelay   = "/org/gnome/desktop/session/idle-delay"
	lockDelay   = "/org/gnome/desktop/screensaver/lock-delay"
	lockEnabled = "/org/gnome/desktop/screensaver/lock-enabled"
	autorun     = "/org/gnome/desktop/media-handling/autorun-never"
	userList    = "/org/gnome/login-screen/disable-user-list"
	bannerPath  = "/org/gnome/login-screen/banner-message-text"
	logoutPath  = "/org/gnome/settings-daemon/plugins/media-keys/logout"
	localDB     = "/etc/dconf/db/local"
	localLocks  = localDB + ".d/locks/00-security-settings-lock"
	userProfile = "/etc/dconf/profile/user"
	aliceDB     = "/home/alice/.config/dconf/user"
	desktopUser = "root:x:0:0::/root:/bin/bash\ngdm:x:42:42::/var/lib/gdm:/usr/sbin/nologin\nalice:x:1000:1000::/home/alice:/bin/bash\nbob:x:1001:1001::/home/bob:/bin/bash\n"
)

// desktopDB is a database that `dconf compile` of Rocky Linux 9 made (testdata/desktop/db): bad has the opposite of what a hardened host has and no locks, types has values of
// the wrong type, locks has locks and none of the values, planted has text that must not be shown.
func desktopDB(t testing.TB, name string) string {
	t.Helper()
	data, err := os.ReadFile("testdata/desktop/db/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// desktopHost is a Rocky Linux 9 with GDM, hardened as the STIG says (testdata/desktop/rocky-9), with changes: a file, a link after a NUL, or nothing at a path for "\x00".
func desktopHost(t testing.TB, changes map[string]string) *hostfs.MemFS {
	t.Helper()
	files := loadTree(t, "desktop/rocky-9")
	files[gdmProgram], files["/usr/bin/gnome-shell"], files["/etc/passwd"] = "", "", desktopUser
	maps.Copy(files, changes)
	m := hostfs.NewMemFS()
	for name, content := range files {
		if target, ok := strings.CutPrefix(content, "\x00"); !ok {
			m.AddFile(name, content, 0o644, 0, 0)
		} else if target != "" {
			m.AddSymlink(name, target)
		}
	}
	return m
}

func TestDesktopOfRocky9(t *testing.T) {
	t.Parallel()
	for _, live := range []bool{true, false} {
		d, f := collectOf[Desktop](t, desktopCollector{}, desktopHost(t, nil), live)
		if d.GUI != "gnome" || !f.Complete || len(f.Unknown)+len(f.Partial)+len(f.Skipped)+len(d.NotApplied) != 0 {
			t.Fatalf("%+v %+v", d, f)
		}
		for name, want := range map[string]string{
			"/org/gnome/login-screen/banner-message-enable": "true", userList: "true", "/org/gnome/login-screen/disable-restart-buttons": "true",
			// printf 'Authorized use only. All use is logged.' | sha256sum
			bannerPath: "sha256:d60bd1d673b61a3b034b42888078329a12222a5286f1dff7249882068e077573",
			"/org/gnome/desktop/media-handling/automount-open": "false", autorun: "true", lockEnabled: "true", lockDelay: "5", idleDelay: "600", logoutPath: "none",
			"/org/gnome/settings-daemon/peripherals/smartcard/removal-action": "lock-screen",
		} {
			if got := said(f, "settings", name, d.Settings); got != want+" | "+localDB {
				t.Errorf("%s: %s, want %s", name, got, want)
			}
			if got := said(f, "others", name, d.Others); got != " | no other value" {
				t.Errorf("%s: others %s", name, got)
			}
		}
		for _, k := range desktopKeys {
			want := "yes | " + localLocks + ":"
			if k.name == bannerText || k.name == "disable-user-list" {
				want = "no | no database of the profile locks it"
			}
			if got := said(f, "locked", k.path(), d.Locked); !strings.HasPrefix(got, want) {
				t.Errorf("%s: locked %s, want %s", k.path(), got, want)
			}
		}
		if got := said(f, "login", "AutomaticLoginEnable", d.Login); got != "false | /etc/gdm/custom.conf:2" {
			t.Error(got)
		}
		if got := said(f, "login", "TimedLoginEnable", d.Login); got != " | /etc/gdm/custom.conf has no line for it in [daemon]" {
			t.Error(got)
		}
	}
}

// The values and the locks are those that gsettings of Rocky Linux 9 printed for the same files.
func TestDesktopSettings(t *testing.T) {
	t.Parallel()
	bad, locks, none := desktopDB(t, "bad"), desktopDB(t, "locks"), "\x00"
	unlocked := func(more map[string]string) map[string]string { // a host with only defaults
		out := map[string]string{localDB: none, localDB + ".d/00-security-settings": none, localLocks: none}
		maps.Copy(out, more)
		return out
	}
	const site, distro = "/etc/dconf/db/site", "/etc/dconf/db/distro"
	hardened := loadTree(t, "desktop/rocky-9")[localDB]
	for _, tt := range []struct {
		name, key string
		changes   map[string]string
		want      string // the value and its source, the other values, the lock
	}{
		{"the defaults", idleDelay, unlocked(nil), "300 | default;  | no other value; no"},
		{"the default of a list", logoutPath, unlocked(nil), "<Control><Alt>Delete | default;  | no other value; no"},
		{"the default of a bool", userList, unlocked(nil), "false | default;  | no other value; no"},
		{"the files are there and dconf update did not run", idleDelay, map[string]string{localDB: none}, "300 | default;  | no other value; no"},
		{"the first database counts", idleDelay, map[string]string{distro: bad}, "600 | " + localDB + ";  | no other value; yes"},
		{"the order is that of the profile", userList, map[string]string{distro: bad, userProfile: "user-db:user\nsystem-db:distro\nsystem-db:local\n"}, "false | " + distro + "; true | " + localDB + " (the login screen); no"},
		{"a lock in a later database", idleDelay, map[string]string{localDB: bad, distro: hardened, distro + ".d/locks/x": idleDelay + "\n", localLocks: none}, "600 | " + distro + ";  | no other value; yes"},
		{"a lock after the value", idleDelay, map[string]string{localDB: bad, distro: locks, distro + ".d/locks/x": "\n" + idleDelay, localLocks: none}, "300 | default;  | no other value; yes"},
		{"a lock before the value", idleDelay, map[string]string{localDB: locks, distro: bad}, "601 | " + distro + ";  | no other value; yes"},
		{"a lock that no file has", idleDelay, map[string]string{localLocks: "#" + idleDelay + "\n " + idleDelay + "\n" + idleDelay + "x\n"}, "600 | " + localDB + ";  | no other value; no"},
		{"a lock in a file alone", idleDelay, map[string]string{localDB: bad}, "601 | " + localDB + ";  | no other value; no"},
		{"a lock in a hidden file", idleDelay, map[string]string{localLocks: none, localDB + ".d/locks/.x": idleDelay + "\n"}, "600 | " + localDB + ";  | no other value; no"},
		{"a number without uint32", idleDelay, unlocked(map[string]string{localDB: desktopDB(t, "types"), distro: bad}), "300 | default, as " + localDB + " has a value of the wrong type;  | no other value; no"},
		{"a text for a bool", autorun, unlocked(map[string]string{localDB: desktopDB(t, "types")}), "false | default, as " + localDB + " has a value of the wrong type;  | no other value; no"},
		{"a profile without the database", idleDelay, map[string]string{userProfile: "user-db:user # own\n\n  system-db:site  \nsystem-db:nowhere"}, "300 | default;  | no other value; no"},
		{"without a profile", idleDelay, map[string]string{userProfile: none}, "300 | default;  | no other value; no"},
		{"a profile of a package", idleDelay, map[string]string{userProfile: none, "/usr/share/dconf/profile/user": "user-db:user\nsystem-db:local\n"}, "600 | " + localDB + ";  | no other value; yes"},
		{"a file as a database", idleDelay, unlocked(map[string]string{userProfile: "user-db:user\nfile-db:/opt/x/db\n", "/opt/x/db": bad}), "601 | /opt/x/db;  | no other value; no"},
		{"an account that cannot change it", idleDelay, map[string]string{aliceDB: bad}, "600 | " + localDB + ";  | no other value; yes"},
		{"an account that has changed it", idleDelay, unlocked(map[string]string{aliceDB: bad, "/root/.config/dconf/user": hardened, "/home/bob/.config/dconf/user": bad}), "300 | default; 600 601 | the account root, the account alice, the account bob; no"},
		{"an account with the same value", lockEnabled, unlocked(map[string]string{aliceDB: hardened}), "true | default;  | no other value; no"},
		{"the login screen in an account of a person", userList, map[string]string{aliceDB: bad}, "true | " + localDB + ";  | no other value; no"},
		{"the login screen in the account of root", userList, map[string]string{"/root/.config/dconf/user": bad}, "true | " + localDB + "; false | the account root; no"},
		{"another account in the home of root", userList, map[string]string{"/etc/passwd": "first:x:1000:1000::/root:/bin/bash\n" + desktopUser, "/root/.config/dconf/user": bad}, "true | " + localDB + "; false | the account root; no"},
		{"the login screen has its own", userList, map[string]string{"/etc/dconf/db/gdm": bad}, "true | " + localDB + "; false | /etc/dconf/db/gdm (the login screen); no"},
		{"the account of the login screen", userList, map[string]string{"/var/lib/gdm/.config/dconf/user": bad}, "true | " + localDB + "; false | the login screen; no"},
		{"the login screen without a profile", userList, map[string]string{"/usr/share/dconf/profile/gdm": none}, "true | " + localDB + "; false | default (the login screen); no"},
		{"another name of the database of the user", idleDelay, unlocked(map[string]string{userProfile: "user-db:mine\n", aliceDB: bad, "/home/alice/.config/dconf/mine": hardened}), "300 | default; 600 | the account alice; no"},
		{"a text as a link", idleDelay, map[string]string{localDB: "\x00site.real", "/etc/dconf/db/site.real": bad}, "601 | " + localDB + ";  | no other value; no"},
	} {
		d, f := collectOf[Desktop](t, desktopCollector{}, desktopHost(t, tt.changes), true)
		lock, _, _ := strings.Cut(said(f, "locked", tt.key, d.Locked), " | ")
		if got := said(f, "settings", tt.key, d.Settings) + "; " + said(f, "others", tt.key, d.Others) + "; " + lock; got != tt.want {
			t.Errorf("%s:\n%s, want\n%s", tt.name, got, tt.want)
		}
		if len(f.Unknown) != 0 {
			t.Errorf("%s: %v %v", tt.name, f.Unknown, f.Skipped)
		}
	}
}

func TestDesktopNotDetermined(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name    string
		changes map[string]string
		live    bool
		unknown string // one of the fields
		why     string
	}{
		{"a database that is none", map[string]string{localDB: "junk"}, true, "settings", localDB + ": not a database"},
		{"an empty database", map[string]string{localDB: ""}, true, "locked", localDB + ": not a database"},
		{"a line that dconf does not know", map[string]string{userProfile: "user-db:user\nservice-db:x\n"}, true, "settings", userProfile + ":2"},
		{"a second database of the user", map[string]string{userProfile: "user-db:user\nuser-db:other\n"}, true, "settings", userProfile + ":2"},
		{"a path as a name", map[string]string{userProfile: "user-db:user\nsystem-db:../x\n"}, true, "settings", userProfile + ":2"},
		{"a long line", map[string]string{userProfile: "user-db:user\nfile-db:/" + strings.Repeat("x", 80) + "\n"}, true, "settings", "too long"},
		{"no database of the user", map[string]string{userProfile: "system-db:local\n"}, true, "locked", "user-db"},
		{"too many databases", map[string]string{userProfile: "user-db:user\n" + strings.Repeat("system-db:site\n", 60)}, true, "settings", "more than 50"},
		{"another profile by the environment", map[string]string{"/etc/profile.d/x.sh": "# x\nexport DCONF_PROFILE=kiosk\n"}, true, "settings", "/etc/profile.d/x.sh sets DCONF_PROFILE"},
		{"another profile by PAM", map[string]string{"/etc/security/pam_env.conf": "DCONF_PROFILE DEFAULT=kiosk\n"}, true, "locked", "/etc/security/pam_env.conf sets DCONF_PROFILE"},
		{"another profile for csh", map[string]string{"/etc/profile.d/x.csh": "setenv DCONF_PROFILE kiosk\n"}, false, "locked", "/etc/profile.d/x.csh sets DCONF_PROFILE"},
		{"accounts of NIS", map[string]string{localDB: desktopDB(t, "bad"), "/etc/passwd": desktopUser + "+::::::\n", "/etc/nsswitch.conf": "passwd: compat\n"}, true, "others." + idleDelay, "/etc/passwd:5"},
		{"a mandatory profile", map[string]string{"/run/dconf/user/1000": "user-db:user\n"}, true, "settings", "/run/dconf/user"},
		{"an account whose database is none", map[string]string{localDB: desktopDB(t, "bad"), aliceDB: "junk"}, true, "others." + idleDelay, aliceDB},
		{"the profile of the login screen", map[string]string{"/usr/share/dconf/profile/gdm": "junk\n"}, true, "others." + userList, "/usr/share/dconf/profile/gdm:1"},
		{"no schemas", map[string]string{localDB: "\x00", "/usr/share/glib-2.0/schemas/gschemas.compiled": "\x00"}, true, "settings." + idleDelay, "no compiled schemas"},
		{"no schema of the setting", map[string]string{localDB: "\x00", "/usr/share/glib-2.0/schemas/gschemas.compiled": desktopDB(t, "bad")}, true, "settings." + idleDelay, "no schema with its default"},
		{"GNOME without GDM", map[string]string{gdmProgram: "\x00"}, true, "login", "without GDM"},
		{"GNOME without GDM, the login screen", map[string]string{gdmProgram: "\x00"}, true, "settings." + userList, "GDM is not installed"},
		{"another desktop", map[string]string{gdmProgram: "\x00", "/usr/bin/gnome-shell": "\x00", "/usr/share/xsessions/plasma.desktop": ""}, true, "settings", "/usr/share/xsessions/plasma.desktop is there"},
		{"an X server", map[string]string{gdmProgram: "\x00", "/usr/bin/gnome-shell": "\x00", "/usr/bin/Xorg": ""}, true, "not_applied", "/usr/bin/Xorg is there"},
		{"a root without its programs", map[string]string{gdmProgram: "\x00"}, false, "gui", "may not be mounted"},
	} {
		_, f := collectOf[Desktop](t, desktopCollector{}, desktopHost(t, tt.changes), tt.live)
		if !slices.Contains(f.Unknown, tt.unknown) || !strings.Contains(strings.Join(f.Skipped, "\n"), tt.why) {
			t.Errorf("%s: %v %q", tt.name, f.Unknown, f.Skipped)
		}
	}
	for _, name := range []string{userProfile, localDB, localLocks, gdmConf, "/usr/share/dconf/profile/gdm", "/etc/dconf/db", "/usr/sbin"} {
		_, f := collectOf[Desktop](t, desktopCollector{}, desktopHost(t, nil).SetError(name, fs.ErrPermission), true)
		if len(f.Unknown) == 0 || len(f.Skipped) == 0 {
			t.Errorf("%s cannot be read: %+v", name, f)
		}
	}
	// A home that cannot be read matters only where an account can set something.
	_, f := collectOf[Desktop](t, desktopCollector{}, desktopHost(t, nil).AddDir("/home/alice", 0o700, 1000, 1000).SetError("/home/alice", fs.ErrPermission), true)
	if len(f.Unknown) != 0 {
		t.Error(f.Unknown)
	}
}

// What GNOME has says nothing about another desktop or login screen beside it.
func TestDesktopWithAnother(t *testing.T) {
	t.Parallel()
	const sessions, lockedBanner = "/usr/share/xsessions/", "locked./org/gnome/login-screen/banner-message-enable"
	for _, tt := range []struct {
		name    string
		changes map[string]string
		unknown []string
	}{
		{"sessions of GNOME", map[string]string{sessions + "gnome.desktop": "", "/usr/share/wayland-sessions/gnome-classic.desktop": ""}, nil},
		{"another session", map[string]string{sessions + "gnome.desktop": "", sessions + "plasma.desktop": ""}, []string{"others." + idleDelay, "locked." + idleDelay}},
		{"another session without locks", map[string]string{sessions + "plasma.desktop": "", localDB: desktopDB(t, "bad")}, []string{"others." + idleDelay}},
		{"another login screen", map[string]string{"/usr/bin/sddm": ""}, []string{"others." + userList, lockedBanner, "login"}},
		{"another login screen, with an automatic login", map[string]string{"/usr/bin/sddm": "", gdmConf: "[daemon]\nAutomaticLoginEnable=true\n"}, []string{"others." + userList, lockedBanner}},
	} {
		_, f := collectOf[Desktop](t, desktopCollector{}, desktopHost(t, tt.changes), true)
		for _, field := range []string{"settings", "others." + idleDelay, "locked." + idleDelay, "others." + userList, lockedBanner, "login", "not_applied"} {
			if slices.Contains(f.Unknown, field) != slices.Contains(tt.unknown, field) {
				t.Errorf("%s: %s in %v", tt.name, field, f.Unknown)
			}
		}
	}
}

func TestDesktopNote(t *testing.T) {
	t.Parallel()
	sssd := map[string]string{"/etc/nsswitch.conf": "passwd: files sss\n", "/etc/sssd/sssd.conf": ""}
	if _, f := collectOf[Desktop](t, desktopCollector{}, desktopHost(t, sssd), true); len(f.Notes) != 0 {
		t.Error(f.Notes) // nobody can change what counts
	}
	sssd[localDB] = desktopDB(t, "bad")
	if _, f := collectOf[Desktop](t, desktopCollector{}, desktopHost(t, sssd), true); len(f.Notes) != 1 || !slices.Contains(f.Notes[0].Fields, "others."+idleDelay) {
		t.Error(f.Notes)
	}
}

func TestDesktopShowsNoText(t *testing.T) {
	t.Parallel()
	planted := desktopDB(t, "planted")
	d, f := collectOf[Desktop](t, desktopCollector{}, desktopHost(t, map[string]string{localDB: planted, aliceDB: planted, "/etc/dconf/db/gdm": desktopDB(t, "types"), localLocks: "PLANTEDLOCK\n",
		gdmConf: "[daemon]\nAutomaticLoginEnable=PLANTEDLOGIN\nAutomaticLogin=PLANTEDNAME\n", userProfile: "user-db:user\nsystem-db:local\nfile-db:/x\n#PLANTEDCOMMENT\n"}), true)
	if got := fmt.Sprintf("%+v %+v", d, f); strings.Contains(got, "PLANTED") || !strings.Contains(got, "another value") {
		t.Error(got)
	}
	_, f = collectOf[Desktop](t, desktopCollector{}, desktopHost(t, map[string]string{userProfile: "PLANTEDLINE\n", localDB: "PLANTEDDATABASE"}), true)
	if got := strings.Join(f.Skipped, "\n"); strings.Contains(got, "PLANTED") || got == "" {
		t.Error(got)
	}
}

func TestDesktopGUI(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct{ file, want string }{
		{"/usr/sbin/sshd", "none"}, {"/usr/bin/Xvfb", "none"}, {"/usr/share/xsessions/README", "none"}, {"/usr/share/wayland-sessions/sway.desktop", "another"},
		{"/usr/sbin/lightdm", "another"}, {gdmProgram, "gnome"}, {"/usr/bin/gnome-shell", "gnome"},
	} {
		d, f := collectOf[Desktop](t, desktopCollector{}, hostfs.NewMemFS().AddFile(tt.file, "", 0o755, 0, 0).AddFile("/usr/sbin/x", "", 0o755, 0, 0), false)
		if d.GUI != tt.want || slices.Contains(f.Unknown, "gui") || (tt.want == "none") != (len(f.Unknown) == 0) {
			t.Errorf("%s: %q %v", tt.file, d.GUI, f.Unknown)
		}
	}
}

func TestDesktopLogin(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct{ conf, run, automatic, timed string }{
		{"[daemon]\nAutomaticLoginEnable = False \n", "\x00", "false", ""},
		{"[daemon]\nAutomaticLoginEnable=true\nAutomaticLoginEnable=false\nTimedLoginEnable=TRUE\n", "\x00", "false", "true"},
		{"[daemon]\nAutomaticLoginEnable=false\n[security]\nAutomaticLoginEnable=true\n", "\x00", "false", ""},
		{"[security]\nAutomaticLoginEnable=false\n", "\x00", "", ""},
		{"[daemon]\n#AutomaticLoginEnable=false\nautomaticloginenable=false\nAutomaticLogin=hunter2\n", "\x00", "", ""},
		{"[daemon]\nAutomaticLoginEnable=hunter2\n", "\x00", "another value", ""},
		{"\x00", "\x00", "", ""},
		{"[daemon]\nAutomaticLoginEnable=false\n", "[daemon]\nAutomaticLoginEnable=true\n", "true", ""},
		{"[daemon]\nAutomaticLoginEnable=true\nTimedLoginEnable=true\n", "[daemon]\nAutomaticLoginEnable=false\nTimedLoginEnable=false\n", "true", "true"},
		{"[daemon]\n", "[daemon]\nAutomaticLoginEnable=false\nTimedLoginEnable=true\n", "", "true"},
		{"\x00", "[daemon]\nAutomaticLoginEnable=false\n", "", ""},
	} {
		d, f := collectOf[Desktop](t, desktopCollector{}, desktopHost(t, map[string]string{gdmConf: tt.conf, gdmRunConf: tt.run}), true)
		if a, b := d.Login["AutomaticLoginEnable"].Value, d.Login["TimedLoginEnable"].Value; a != tt.automatic || b != tt.timed || len(f.Unknown) != 0 {
			t.Errorf("%q: %q %q %v", tt.conf, a, b, f.Unknown)
		}
	}
	d, _ := collectOf[Desktop](t, desktopCollector{}, desktopHost(t, map[string]string{gdmRunConf: "[daemon]\nAutomaticLoginEnable=true\n"}).AddFile("/usr/sbin/x", "", 0o755, 0, 0), false)
	if got := d.Login["AutomaticLoginEnable"].Value; got != "false" {
		t.Errorf("a mounted root: %q", got)
	}
}

func TestDesktopNotApplied(t *testing.T) {
	t.Parallel()
	file := localDB + ".d/00-security-settings"
	for _, tt := range []struct {
		name   string
		change func(*hostfs.MemFS)
		want   []string
	}{
		{"a file", func(m *hostfs.MemFS) { m.SetModified(file, time.Second) }, []string{localDB + " is older than " + file}},
		{"a part of a second", func(m *hostfs.MemFS) { m.SetModified(file, time.Second-1) }, nil},
		{"dconf update ran after it", func(m *hostfs.MemFS) { m.SetModified(file, time.Second).SetModified(localDB, time.Second) }, nil},
		{"a lock", func(m *hostfs.MemFS) { m.SetModified(localLocks, time.Hour) }, []string{localDB + " is older than " + localLocks}},
		{"a file of another database", func(m *hostfs.MemFS) {
			m.AddFile("/etc/dconf/db/site.d/x", "", 0o644, 0, 0).SetModified("/etc/dconf/db/site.d/x", time.Hour)
		}, []string{"/etc/dconf/db/site is older than /etc/dconf/db/site.d/x"}},
		{"never applied", func(m *hostfs.MemFS) { m.AddFile("/etc/dconf/db/new.d/x", "", 0o644, 0, 0) }, []string{"/etc/dconf/db/new does not exist, but /etc/dconf/db/new.d/x does"}},
		{"an empty directory", func(m *hostfs.MemFS) { m.AddDir("/etc/dconf/db/new.d/locks", 0o755, 0, 0) }, nil},
		{"a file that was removed", func(m *hostfs.MemFS) { m.SetModified(localDB+".d", time.Hour) }, []string{localDB + " is older than " + localDB + ".d"}},
		{"a database that is a link", func(m *hostfs.MemFS) {
			m.AddFile("/etc/dconf/db/new.d/x", "", 0o644, 0, 0).AddFile("/srv/new", "", 0o644, 0, 0).AddSymlink("/etc/dconf/db/new", "/srv/new")
		}, nil},
		{"an old database that is a link", func(m *hostfs.MemFS) {
			m.AddFile("/etc/dconf/db/new.d/x", "", 0o644, 0, 0).SetModified("/etc/dconf/db/new.d/x", time.Hour).AddFile("/srv/new", "", 0o644, 0, 0).AddSymlink("/etc/dconf/db/new", "/srv/new")
		}, []string{"/etc/dconf/db/new is older than /etc/dconf/db/new.d/x"}},
		{"a link that leads nowhere", func(m *hostfs.MemFS) {
			m.AddFile("/etc/dconf/db/new.d/x", "", 0o644, 0, 0).AddSymlink("/etc/dconf/db/new", "/srv/new")
		}, []string{"/etc/dconf/db/new does not exist, but /etc/dconf/db/new.d/x does"}},
		{"a hidden file", func(m *hostfs.MemFS) {
			m.AddFile(localDB+".d/.x.swp", "", 0o644, 0, 0).SetModified(localDB+".d/.x.swp", time.Hour)
		}, nil},
	} {
		m := desktopHost(t, nil)
		tt.change(m)
		d, f := collectOf[Desktop](t, desktopCollector{}, m, true)
		if !slices.Equal(d.NotApplied, tt.want) || len(f.Unknown)+len(f.Partial) != 0 {
			t.Errorf("%s: %q %v", tt.name, d.NotApplied, f)
		}
	}
	_, f := collectOf[Desktop](t, desktopCollector{}, desktopHost(t, nil).SetError(localDB+".d/locks", fs.ErrPermission), true)
	if !slices.Contains(f.Partial, "not_applied") {
		t.Error(f)
	}
}

// An image can hold any file. A crafted database must not take memory or time, nor end in anything but a value or an error.
func TestGVDBIsBounded(t *testing.T) {
	// Not parallel: it measures the memory of the whole process.
	const items = 300_000
	name := idleDelay
	hash := uint32(5381)
	for i := range len(name) {
		hash = hash*33 + uint32(name[i])
	}
	le := binary.LittleEndian
	// One bucket whose entries all have the hash of the name, each the child of the one before it.
	data := append([]byte("GVariant"), make([]byte, 16+8+4)...)
	le.PutUint32(data[28:], 1)
	for i := range uint32(items) {
		item := make([]byte, gvdbItem)
		le.PutUint32(item, hash)
		le.PutUint32(item[4:], i-1)
		le.PutUint32(item[8:], 0)
		le.PutUint16(item[12:], 0xffff)
		item[14] = 'v'
		data = append(data, item...)
	}
	le.PutUint32(data[16:], 24)
	le.PutUint32(data[20:], uint32(len(data)))
	g, err := openGVDB(data)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := g.find(name, 'v'); err == nil {
		t.Error("entries without end")
	}
	// Numbers as large as they can be.
	for at := 16; at < 36; at += 4 {
		for _, n := range []uint32{0xffffffff, 0x7ffffff, uint32(len(data)), uint32(len(data)) - 4} {
			large := slices.Clone(data)
			le.PutUint32(large[at:], n)
			if g, err := openGVDB(large); err == nil {
				_, _ = g.find(name, 'v')
				_, _ = g.sub(".locks")
			}
		}
	}

	// Many accounts whose homes are links to one large database.
	passwd := strings.Builder{}
	m := desktopHost(t, map[string]string{localDB: "\x00", aliceDB: "GVariant" + strings.Repeat("\x00", 7<<20)})
	for i := range 3000 {
		home := "/h/" + strings.Repeat("x", i%50) + string(rune('a'+i%26)) + strings.Repeat("y", i/50)
		passwd.WriteString("u:x:1000:1000::" + home + ":/bin/bash\n")
		m.AddSymlink(home, "/home/alice")
	}
	m.AddFile("/etc/passwd", passwd.String(), 0o644, 0, 0)
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	f, err := desktopCollector{}.Collect(context.Background(), hostfs.NewTestHost(m, nil, true))
	runtime.ReadMemStats(&after)
	if err != nil || !slices.Contains(f.Unknown, "others."+idleDelay) {
		t.Errorf("%v %v", err, f.Unknown)
	}
	if used := after.TotalAlloc - before.TotalAlloc; used > 200<<20 {
		t.Errorf("%d MB for the databases of the accounts", used>>20)
	}

	// Profiles that name one large database again and again, and many of them.
	large := "GVariant" + strings.Repeat("\x00", 8) + "\x18\x00\x00\x00\x20\x00\x00\x00" + strings.Repeat("\x00", 7<<20)
	for _, tt := range []struct {
		line  string
		files int
	}{{"file-db:/x\n", 1}, {"file-db:/x%d\n", 49}} {
		profile, files := "user-db:user\n", map[string]string{"/x": large}
		for i := range 49 {
			if tt.files == 1 {
				profile += tt.line
				continue
			}
			profile += fmt.Sprintf(tt.line, i)
			files[fmt.Sprintf("/x%d", i)] = large
		}
		files[userProfile], files["/usr/share/dconf/profile/gdm"] = profile, profile
		m := desktopHost(t, files)
		runtime.ReadMemStats(&before)
		f, err := desktopCollector{}.Collect(context.Background(), hostfs.NewTestHost(m, nil, true))
		runtime.ReadMemStats(&after)
		if used := after.TotalAlloc - before.TotalAlloc; err != nil || used > 200<<20 || slices.Contains(f.Unknown, "settings") != (tt.files > 1) {
			t.Errorf("%d MB for %d databases of the profiles: %v %v", used>>20, tt.files, err, f.Skipped)
		}
	}
}

func TestGVariant(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct{ data, kind, want string }{
		{"\x01", "b", "true"}, {"\x00", "b", "false"}, {"\x02", "b", "?"}, {"", "b", "?"}, {"\x58\x02\x00\x00", "u", "600"}, {"\x58\x02", "u", "?"},
		{"abc\x00", "s", "abc"}, {"\x00", "s", ""}, {"abc", "s", "?"}, {"a\x00c\x00", "s", "?"}, {"\xff\x00", "s", "?"}, {"", "s", "?"},
		{"", "as", ""}, {"\x00\x01", "as", ""}, {"a\x00bc\x00\x02\x05", "as", "a|bc"}, {"a\x00bc\x00\x05\x02", "as", "?"}, {"\xff", "as", "?"}, {"\x00", "as", "?"}, {"a\x00\x09\x02", "as", "?"}, {"x", "v", "?"},
	} {
		got := "?"
		if v, err := gvariant([]byte(tt.data), tt.kind, binary.LittleEndian); err == nil {
			got = strings.Join(v, "|")
		}
		if got != tt.want {
			t.Errorf("%q as %s: %q, want %q", tt.data, tt.kind, got, tt.want)
		}
	}
	for _, tt := range []struct{ data, tuple, kind, want string }{
		{"\x01", "(b)", "b", "true"}, {"abc\x00", "(s)", "s", "abc"}, {"none\x00\x00\x00\x00\x01\x02\x03\x04\x05", "(s(yau))", "s", "none"}, {"none\x00\xff", "(s(yau))", "s", "?"},
		{"\x58\x02\x00\x00", "(b)", "u", "?"}, {"\x58\x02", "(u)", "u", "?"}, {"", "(s(yau))", "s", "?"},
	} {
		got := "?"
		if v, err := gvariantFirst([]byte(tt.data), tt.tuple, tt.kind, binary.LittleEndian); err == nil {
			got = strings.Join(v, "|")
		}
		if got != tt.want {
			t.Errorf("%q of %s: %q, want %q", tt.data, tt.tuple, got, tt.want)
		}
	}
	// A big-endian machine writes its header and its numbers the other way round.
	if _, err := openGVDB([]byte("raVGtnai" + strings.Repeat("\x00", 16))); err == nil {
		t.Error("a table of no bytes")
	}
}

func FuzzGVDB(f *testing.F) {
	for _, dir := range []string{"testdata/desktop/db", "testdata/desktop/rocky-9/etc/dconf/db"} {
		entries, err := os.ReadDir(dir)
		if err != nil {
			f.Fatal(err)
		}
		for _, e := range entries {
			if e.Type().IsRegular() {
				data, err := os.ReadFile(path.Join(dir, e.Name()))
				if err != nil {
					f.Fatal(err)
				}
				f.Add(data)
			}
		}
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		m := hostfs.NewMemFS().AddFile(gdmProgram, "", 0o755, 0, 0).AddFile("/etc/passwd", desktopUser, 0o644, 0, 0).AddFile(userProfile, "user-db:user\nsystem-db:local\n", 0o644, 0, 0).
			AddFile(localDB, string(data), 0o644, 0, 0).AddFile(aliceDB, string(data), 0o600, 1000, 1000).AddFile("/usr/share/glib-2.0/schemas/gschemas.compiled", string(data), 0o644, 0, 0)
		if _, err := (desktopCollector{}).Collect(context.Background(), hostfs.NewTestHost(m, nil, true)); err != nil {
			t.Error(err)
		}
	})
}

func FuzzDconfProfile(f *testing.F) {
	f.Add("user-db:user\nsystem-db:local\n", "[daemon]\nAutomaticLoginEnable=false\n")
	f.Add("user-db:user # x\nfile-db:/etc/dconf/db/local", "[daemon]\nTimedLoginEnable = true")
	hardened, err := os.ReadFile("testdata/desktop/rocky-9" + localDB)
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, profile, conf string) {
		m := hostfs.NewMemFS().AddFile(gdmProgram, "", 0o755, 0, 0).AddFile("/etc/passwd", desktopUser, 0o644, 0, 0).AddFile(userProfile, profile, 0o644, 0, 0).
			AddFile(localDB, string(hardened), 0o644, 0, 0).AddFile(gdmConf, conf, 0o644, 0, 0)
		if _, err := (desktopCollector{}).Collect(context.Background(), hostfs.NewTestHost(m, nil, true)); err != nil {
			t.Error(err)
		}
	})
}

func TestShownShortcuts(t *testing.T) {
	t.Parallel()
	k := desktopKey{name: "logout", kind: "as"}
	for want, words := range map[string][]string{"none": {""}, "another value": {"none"}, "<Control>q,another value": {"<Control>q", "a b"}} {
		if got := shownDesktop(k, words); got != want {
			t.Errorf("%q: %q, want %q", words, got, want)
		}
	}
}

func TestShownRemovalAction(t *testing.T) {
	t.Parallel()
	k := desktopKey{name: "removal-action", kind: "s"}
	for word, want := range map[string]string{"none": "none", "lock-screen": "lock-screen", "force-logout": "force-logout", "hunter": "another value", "": "another value"} {
		if got := shownDesktop(k, []string{word}); got != want {
			t.Errorf("%q: %q, want %q", word, got, want)
		}
	}
}
