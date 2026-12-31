package collect

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"path"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/with-developer/vmsctl/internal/engine"
	"github.com/with-developer/vmsctl/internal/facts"
	"github.com/with-developer/vmsctl/internal/hostfs"
)

// Desktop are the `desktop` facts: what GNOME and its login screen (GDM) are set to for everybody. The settings are read from the databases that dconf uses, which `dconf update`
// makes from the files in /etc/dconf/db/*.d: an edit of those files alone changes nothing here.
type Desktop struct {
	// GUI is the graphical interface that is installed: "gnome" (GNOME Shell or GDM), "another", or "none" when there is no session to choose at a login screen, no X server for a
	// screen and no login screen. Without GNOME the other fields have nothing; with another interface they are not determined.
	GUI string `json:"gui"`
	// Settings are the values of the settings of GNOME that are looked at, by their dconf path such as /org/gnome/desktop/session/idle-delay: what somebody has who has
	// set nothing. A list has its entries with commas between them, "none" without any; the text of the banner is "sha256:" and the checksum of its words with one blank between
	// them, and "" without a text.
	Settings map[string]facts.Setting `json:"settings"`
	// Others are the values that differ from those of Settings, with blanks between them: that of the login screen, and those that accounts of /etc/passwd have set for
	// themselves where nothing locks the setting (for the login screen only what root and gdm have set). "" without any.
	Others map[string]facts.Setting `json:"others"`
	// Locked says "yes" for a setting that users cannot change: it is locked in a database of the profile, and in a file in the directory locks that this database is made from.
	Locked map[string]facts.Setting `json:"locked"`
	// Login has the keys of the section [daemon] in GDM's custom.conf that let somebody in without a password: AutomaticLoginEnable and TimedLoginEnable. "true", "false", "another
	// value", or "" without a line.
	Login map[string]facts.Setting `json:"login"`
	// NotApplied are the databases in /etc/dconf/db that are older than one of the files that they are made from, or than the directory of these, and those that were not made at all.
	NotApplied []string `json:"not_applied"`
}

const (
	dconfDB        = "/etc/dconf/db"
	dconfMandatory = "/run/dconf/user"
	gdmProgram     = "/usr/sbin/gdm"
	gdmConf        = "/etc/gdm/custom.conf"
	gdmRunConf     = "/run/gdm/custom.conf"

	// Limits. A database of a large desktop has some 100 KB, and the compiled schemas of all of GNOME less than 1 MB.
	dconfMaxFile    = 8 << 20
	dconfMaxUsers   = 64 << 20 // bytes of the databases of all users
	dconfMaxProfile = 64 << 20 // and of those that the profiles name, which are held at the same time
	dconfMaxHomes   = 5000
	dconfMaxSources = 50 // databases of a profile
	dconfMaxValues  = 50 // of a setting
	dconfMaxNotes   = 50
)

// desktopKey is a setting of GNOME that is looked at.
type desktopKey struct {
	schema, name string
	kind         string // its type; "" when only its lock matters
	greeter      bool   // the login screen has it, and reads a profile of its own
}

func (k desktopKey) path() string {
	return "/" + strings.ReplaceAll(k.schema, ".", "/") + "/" + k.name
}

const bannerText = "banner-message-text"

var desktopKeys = []desktopKey{
	{"org.gnome.login-screen", "banner-message-enable", "b", true},
	{"org.gnome.login-screen", bannerText, "s", true},
	{"org.gnome.login-screen", "disable-restart-buttons", "b", true},
	{"org.gnome.login-screen", "disable-user-list", "b", true},
	{"org.gnome.desktop.media-handling", "automount-open", "b", false},
	{"org.gnome.desktop.media-handling", "autorun-never", "b", false},
	{"org.gnome.desktop.screensaver", "lock-enabled", "b", false},
	{"org.gnome.desktop.screensaver", "lock-delay", "u", false},
	{"org.gnome.desktop.screensaver", "picture-uri", "", false},
	{"org.gnome.desktop.session", "idle-delay", "u", false},
	{"org.gnome.settings-daemon.peripherals.smartcard", "removal-action", "s", false},
	{"org.gnome.settings-daemon.plugins.media-keys", "logout", "as", false},
}

type desktopCollector struct{}

func (desktopCollector) Name() string          { return "desktop" }
func (desktopCollector) Version() int          { return 1 }
func (desktopCollector) Access() engine.Access { return engine.AccessFilesystem }
func (desktopCollector) Type() reflect.Type    { return reflect.TypeFor[Desktop]() }

func (desktopCollector) Collect(ctx context.Context, h *hostfs.Host) (engine.Facts, error) {
	d := &desktopReader{fsys: h.FS, live: h.Live, named: map[string]int{}, opened: map[string]*gvdb{}, facts: &Desktop{Settings: map[string]facts.Setting{}, Others: map[string]facts.Setting{}, Locked: map[string]facts.Setting{}, Login: map[string]facts.Setting{}, NotApplied: []string{}}}
	d.out = engine.Facts{Value: d.facts, Complete: true}
	gui, found, err := desktopGUI(h)
	switch {
	case err != nil:
		d.unknown(err, "gui", "settings", "others", "locked", "login", "not_applied")
		return d.out, nil
	case gui == "another":
		d.unknown(errors.New(found+" is there: a graphical interface is installed, and it is neither GNOME nor GDM: vmsctl does not know its settings"), "settings", "others", "locked", "login", "not_applied")
	}
	if d.facts.GUI = gui; gui != "gnome" {
		return d.out, nil
	}
	gdm, err := pathExists(h.FS, gdmProgram)
	if err != nil {
		d.unknown(err, "login")
	}
	if err := d.settings(ctx, gdm); err != nil {
		return engine.Facts{}, err
	}
	if gdm {
		d.login()
	} else if err == nil {
		d.unknown(errors.New("GNOME is installed without GDM: vmsctl does not know the settings of another login screen"), "login")
	}
	d.notApplied()
	if err := d.otherDesktops(gdm); err != nil {
		d.unknown(err, "settings", "others", "locked", "login")
	}
	return d.out, nil
}

// pathExists says whether there is something at a path.
func pathExists(fsys hostfs.FS, name string) (bool, error) {
	_, err := fsys.Stat(name)
	if hostfs.IsMissing(err) {
		return false, nil
	}
	return err == nil, err
}

// otherLogins are the programs of login screens other than GDM.
var otherLogins = []string{"/usr/bin/sddm", "/usr/sbin/lightdm", "/usr/sbin/lxdm", "/usr/bin/lxdm", "/usr/bin/xdm", "/usr/sbin/xdm"}

// firstThere is the first of some files that exists, "" for none.
func firstThere(fsys hostfs.FS, names []string) (string, error) {
	for _, name := range names {
		if there, err := pathExists(fsys, name); there || err != nil {
			return name, err
		}
	}
	return "", nil
}

// otherSession is a session that a login screen offers and that is none of GNOME's (gnome.desktop, gnome-classic.desktop and so on), "" for none.
func otherSession(fsys hostfs.FS) (string, error) {
	return session(fsys, func(name string) bool { return !strings.HasPrefix(name, "gnome") })
}

func session(fsys hostfs.FS, is func(name string) bool) (string, error) {
	for _, dir := range []string{"/usr/share/xsessions", "/usr/share/wayland-sessions", "/usr/local/share/xsessions", "/usr/local/share/wayland-sessions"} {
		entries, err := fsys.ReadDir(dir)
		if err != nil && !hostfs.IsMissing(err) {
			return "", err
		}
		for _, e := range entries {
			if strings.HasSuffix(e.Name(), ".desktop") && is(e.Name()) {
				return e.Path, nil
			}
		}
	}
	return "", nil
}

// otherDesktops takes back what would pass for a host that has GNOME and another desktop, or GDM and another login screen: they do not follow the settings of GNOME. What is wrong
// for GNOME stays.
func (d *desktopReader) otherDesktops(gdm bool) error {
	other, err := otherSession(d.fsys)
	if err != nil {
		return err
	}
	login := ""
	if gdm {
		if login, err = firstThere(d.fsys, otherLogins); err != nil {
			return err
		}
	}
	for _, k := range desktopKeys {
		why := errors.New(other + " is a session of another desktop than GNOME: vmsctl does not know its settings")
		if k.greeter {
			why = errors.New(login + " is another login screen than GDM: vmsctl does not know its settings")
		}
		if k.greeter && login == "" || !k.greeter && other == "" {
			continue
		}
		d.partly(why, k)
		if d.facts.Locked[k.path()].Value == "yes" {
			d.unknown(why, "locked."+k.path())
		}
	}
	if login != "" && d.facts.Login["AutomaticLoginEnable"].Value == "false" && d.facts.Login["TimedLoginEnable"].Value != "true" {
		d.unknown(errors.New(login+" is another login screen than GDM: vmsctl does not know its settings"), "login")
	}
	return nil
}

// desktopGUI finds the graphical interface that is installed. An X server that draws on no screen (Xvfb) and the libraries of X are none.
func desktopGUI(h *hostfs.Host) (gui, found string, err error) {
	if err := programsMounted(h); err != nil {
		return "", "", err
	}
	found, err = firstThere(h.FS, []string{gdmProgram, "/usr/bin/gnome-shell", "/usr/local/bin/gnome-shell"})
	if found != "" || err != nil {
		return "gnome", found, err
	}
	found, err = firstThere(h.FS, append([]string{"/usr/bin/Xorg", "/usr/libexec/Xorg"}, otherLogins...))
	if found == "" && err == nil {
		found, err = session(h.FS, func(string) bool { return true })
	}
	if found != "" || err != nil {
		return "another", found, err
	}
	return "none", "", nil
}

type desktopReader struct {
	fsys    hostfs.FS
	live    bool
	facts   *Desktop
	out     engine.Facts
	schemas []*gvdb          // compiled ones, the first that has a schema counts
	noted   error            // why they cannot be read
	named   map[string]int   // how many have another value of a setting
	opened  map[string]*gvdb // the databases that profiles name
	size    int64            // of these
}

func (d *desktopReader) skip(why string) {
	if len(d.out.Skipped) < dconfMaxNotes && !slices.Contains(d.out.Skipped, why) {
		d.out.Skipped = append(d.out.Skipped, why)
	}
}

// unknown notes fields that are not determined, and why.
func (d *desktopReader) unknown(why error, fields ...string) {
	for _, f := range fields {
		if !slices.Contains(d.out.Unknown, f) {
			d.out.Unknown = append(d.out.Unknown, f)
		}
	}
	d.skip(why.Error())
}

// partly notes that there may be more values of settings.
func (d *desktopReader) partly(why error, keys ...desktopKey) {
	for _, k := range keys {
		d.unknown(why, "others."+k.path())
	}
}

// dconfSource is a line of a profile: a database with values and locks.
type dconfSource struct {
	user          string // the name of the database of the user, "" for the others
	file          string
	values, locks *gvdb // nil without the file
}

// open reads a database. One that is not there has no values, as for dconf.
func (d *desktopReader) open(name string) (*gvdb, error) {
	data, err := hostfs.ReadLargeFile(d.fsys, name, dconfMaxFile)
	if hostfs.IsMissing(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	g, err := openGVDB(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	return g, nil
}

// shared opens a database that a profile names, once for all of its lines and for both profiles.
func (d *desktopReader) shared(name string) (*gvdb, error) {
	if g, ok := d.opened[name]; ok {
		return g, nil
	}
	if fi, err := d.fsys.Stat(name); err == nil {
		if d.size += fi.Size; d.size > dconfMaxProfile {
			return nil, fmt.Errorf("%s: the databases of the dconf profiles have more than %d MB", name, dconfMaxProfile>>20)
		}
	}
	g, err := d.open(name)
	if err == nil {
		d.opened[name] = g
	}
	return g, err
}

// profile reads a profile of dconf: the databases whose values count, the first before the others. Without the file for users only the user's own database counts, and without that
// for the login screen none.
func (d *desktopReader) profile(name string) ([]dconfSource, error) {
	var data []byte
	from, err := "", error(nil)
	for _, dir := range []string{"/etc", "/usr/local/share", "/usr/share"} {
		from = dir + "/dconf/profile/" + name
		if data, err = d.fsys.ReadFile(from); !hostfs.IsMissing(err) {
			break
		}
	}
	if hostfs.IsMissing(err) {
		if name == "user" {
			return []dconfSource{{user: "user"}}, nil
		}
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var sources []dconfSource
	n := 0
	for line := range strings.Lines(string(data)) {
		n++
		line, _, _ = strings.Cut(line, "#")
		if len(line) >= 79 { // dconf reads it in parts
			return nil, fmt.Errorf("%s:%d: the line is too long", from, n)
		}
		if line = trimASCII(line); line == "" {
			continue
		}
		kind, rest, _ := strings.Cut(line, ":")
		s := dconfSource{file: rest}
		plain := rest != "" && rest != "." && rest != ".." && !strings.ContainsAny(rest, "/ \t")
		switch {
		case kind == "user-db" && plain && len(sources) == 0:
			s = dconfSource{user: rest}
		case kind == "system-db" && plain:
			s.file = dconfDB + "/" + rest
		case kind == "file-db" && path.IsAbs(rest) && path.Clean(rest) == rest:
		default:
			return nil, fmt.Errorf("%s:%d: not a line that vmsctl can follow", from, n)
		}
		if len(sources) == dconfMaxSources {
			return nil, fmt.Errorf("%s: more than %d databases", from, dconfMaxSources)
		}
		if s.user == "" {
			if s.values, err = d.shared(s.file); err != nil {
				return nil, err
			}
			if s.values != nil {
				if s.locks, err = s.values.sub(".locks"); err != nil {
					return nil, fmt.Errorf("%s: %w", s.file, err)
				}
			}
		}
		sources = append(sources, s)
	}
	return sources, nil
}

// lockedBy is the last database that locks a setting, 0 when none does. The first database of a profile locks nothing.
func lockedBy(sources []dconfSource, name string) (int, error) {
	for i := len(sources) - 1; i > 0; i-- {
		if sources[i].locks == nil {
			continue
		}
		pointer, err := sources[i].locks.find(name, 'v')
		if err != nil {
			return 0, fmt.Errorf("%s: %w", sources[i].file, err)
		}
		if pointer != nil {
			return i, nil
		}
	}
	return 0, nil
}

// value is what a setting has with the databases of a profile, as dconf finds it: databases before the one that locks it do not count, then the first with a value does. own is
// the database of a user, nil for one who has set nothing. A value of another type than that of the setting is not used, nor is that of the next database.
func (d *desktopReader) value(sources []dconfSource, own *gvdb, k desktopKey, locked int) (facts.Setting, error) {
	for i := locked; i < len(sources); i++ {
		s := sources[i]
		if s.user != "" {
			s.values, s.file = own, "the database of the account"
		}
		if s.values == nil {
			continue
		}
		data, kind, err := s.values.value(k.path())
		if err != nil {
			return facts.Setting{}, fmt.Errorf("%s: %w", s.file, err)
		}
		if kind == "" {
			continue
		}
		if kind != k.kind {
			v, err := d.standard(k)
			v.Source += ", as " + s.file + " has a value of the wrong type"
			return v, err
		}
		words, err := gvariant(data, kind, s.values.order)
		if err != nil {
			return facts.Setting{}, fmt.Errorf("%s: %w", s.file, err)
		}
		return facts.Setting{Value: shownDesktop(k, words), Explicit: true, Source: s.file}, nil
	}
	return d.standard(k)
}

// standard is the default of a setting, from the compiled schemas.
func (d *desktopReader) standard(k desktopKey) (facts.Setting, error) {
	if d.schemas == nil && d.noted == nil {
		d.noted = errors.New("no compiled schemas of GSettings")
		for _, dir := range []string{"/usr/local/share", "/usr/share"} {
			g, err := d.open(dir + "/glib-2.0/schemas/gschemas.compiled")
			if err != nil {
				d.schemas, d.noted = nil, err
				break
			}
			if g != nil {
				d.schemas, d.noted = append(d.schemas, g), nil
			}
		}
	}
	if d.noted != nil {
		return facts.Setting{}, d.noted
	}
	for _, g := range d.schemas {
		schema, err := g.sub(k.schema)
		if err != nil {
			return facts.Setting{}, fmt.Errorf("the compiled schemas of GSettings: %w", err)
		}
		if schema == nil {
			continue
		}
		data, tuple, err := schema.value(k.name)
		if err != nil {
			return facts.Setting{}, fmt.Errorf("the compiled schemas of GSettings: %w", err)
		}
		if strings.Contains(tuple, "a{sv}") {
			return facts.Setting{}, fmt.Errorf("%s has another default for each desktop", k.path())
		}
		words, err := gvariantFirst(data, tuple, k.kind, g.order)
		if err != nil {
			return facts.Setting{}, fmt.Errorf("the compiled schemas of GSettings: %s: %w", k.path(), err)
		}
		return facts.Setting{Value: shownDesktop(k, words), Source: "default"}, nil
	}
	return facts.Setting{}, fmt.Errorf("no database has %s, and there is no schema with its default", k.path())
}

var (
	removalActions    = []string{"none", "lock-screen", "force-logout"} // all that GNOME knows
	desktopShortcutRe = regexp.MustCompile(`^[A-Za-z0-9_<>-]{1,60}$`)
)

// shownDesktop is a value as the facts have it. Text that a user or an administrator can choose freely is not shown.
func shownDesktop(k desktopKey, words []string) string {
	switch {
	case k.name == bannerText:
		text := strings.Join(strings.Fields(words[0]), " ")
		if text == "" {
			return ""
		}
		sum := sha256.Sum256([]byte(text))
		return "sha256:" + hex.EncodeToString(sum[:])
	case k.kind == "s" && !slices.Contains(removalActions, words[0]):
		return "another value"
	case k.kind == "as":
		words = slices.DeleteFunc(slices.Clone(words), func(w string) bool { return w == "" })
		for i, w := range words {
			if !desktopShortcutRe.MatchString(w) || w == "none" { // "none" is a list without any
				words[i] = "another value"
			}
		}
		if len(words) == 0 {
			return "none"
		}
		if len(words) > 5 {
			words = append(words[:5], "others")
		}
	}
	return strings.Join(words, ",")
}

// settings reads the values and the locks.
func (d *desktopReader) settings(ctx context.Context, gdm bool) error {
	users, err := d.profile("user")
	if err == nil {
		err = d.otherProfile()
	}
	if err == nil && (len(users) == 0 || users[0].user == "") {
		err = errors.New("the dconf profile for users does not begin with a database of the user (user-db)")
	}
	if err != nil {
		d.unknown(err, "settings", "others", "locked")
		return nil
	}
	greeter, greeterErr := []dconfSource(nil), error(nil)
	if gdm {
		greeter, greeterErr = d.profile("gdm")
	}
	var open, greeterOpen []desktopKey // those that somebody can set
	for _, k := range desktopKeys {
		name := k.path()
		if k.greeter && !gdm {
			d.unknown(errors.New("GDM is not installed: vmsctl does not know the settings of another login screen"), "settings."+name, "others."+name, "locked."+name)
			continue
		}
		locked, err := lockedBy(users, name)
		if err != nil {
			d.unknown(err, "settings."+name, "others."+name, "locked."+name)
			continue
		}
		d.lock(users, name, locked)
		if k.kind == "" {
			continue
		}
		v, err := d.value(users, nil, k, locked)
		if err != nil {
			d.unknown(err, "settings."+name, "others."+name)
			continue
		}
		d.facts.Settings[name], d.facts.Others[name] = v, facts.Setting{Source: "no other value"}
		if locked == 0 {
			open = append(open, k)
		}
		if !k.greeter {
			continue
		}
		if locked, err = lockedBy(greeter, name); err == nil {
			v, err = d.value(greeter, nil, k, locked)
		}
		if greeterErr != nil {
			err = greeterErr
		}
		if err != nil {
			d.partly(err, k)
			continue
		}
		d.add(k, v, v.Source+" (the login screen)")
		if locked == 0 && len(greeter) > 0 && greeter[0].user != "" {
			greeterOpen = append(greeterOpen, k)
		}
	}
	if len(open)+len(greeterOpen) > 0 {
		return d.accounts(ctx, users, open, greeter, greeterOpen)
	}
	return nil
}

// add adds a value that counts for some, when it is not that of everybody.
func (d *desktopReader) add(k desktopKey, v facts.Setting, who string) {
	name := k.path()
	if v.Value == d.facts.Settings[name].Value {
		return
	}
	value := strings.ReplaceAll(v.Value, " ", "-")
	if value == "" {
		value = "empty"
	}
	o := d.facts.Others[name]
	values := strings.Fields(o.Value)
	if !slices.Contains(values, value) {
		if len(values) == dconfMaxValues {
			d.partly(fmt.Errorf("%s has more than %d values", name, dconfMaxValues), k)
			return
		}
		o.Value = strings.Join(append(values, value), " ")
	}
	switch d.named[name]++; d.named[name] {
	case 1:
		o.Source = who
	case 11:
		o.Source += " and others"
	default:
		if d.named[name] < 11 {
			o.Source += ", " + who
		}
	}
	o.Explicit = true
	d.facts.Others[name] = o
}

// otherProfile is an error when users may have another profile than /etc/dconf/profile/user: a mandatory one, or one that the environment of every login names.
func (d *desktopReader) otherProfile() error {
	if d.live {
		entries, err := d.fsys.ReadDir(dconfMandatory)
		if err != nil && !hostfs.IsMissing(err) {
			return err
		}
		if len(entries) > 0 {
			return errors.New(dconfMandatory + " has a dconf profile of its own for some users")
		}
	}
	files, err := environmentFiles(d.fsys)
	if err != nil {
		return err
	}
	for _, name := range files {
		line, err := lineWith(d.fsys, name, func(line string) bool { return strings.Contains(line, "DCONF_PROFILE") })
		if err != nil {
			return err
		}
		if line > 0 {
			return errors.New(name + " sets DCONF_PROFILE, which names another dconf profile")
		}
	}
	return nil
}

// environmentFiles are the files that set the environment of every login: some of them may not be there.
func environmentFiles(fsys hostfs.FS) ([]string, error) {
	files := []string{"/etc/environment", "/etc/security/pam_env.conf", "/etc/profile", "/etc/bashrc", "/etc/csh.login", "/etc/csh.cshrc"}
	for _, pattern := range []string{"/etc/profile.d/*.sh", "/etc/profile.d/*.csh", "/etc/environment.d/*.conf", "/usr/lib/environment.d/*.conf"} {
		matches, err := globAll(fsys, pattern)
		if err != nil {
			return nil, err
		}
		files = append(files, matches...)
	}
	if len(files) > 1000 {
		return nil, errors.New("more than 1000 files set the environment")
	}
	return files, nil
}

// globAll is hostfs.Glob that fails when there may be more matches.
func globAll(fsys hostfs.FS, pattern string) ([]string, error) {
	matches, problems, err := hostfs.Glob(fsys, pattern)
	if err == nil && len(problems) > 0 {
		err = errors.New(problems[0])
	}
	return matches, err
}

// lineWith is the number of the first line of a file that is no comment and that says so, 0 when there is none, or no such file.
func lineWith(fsys hostfs.FS, name string, says func(line string) bool) (int, error) {
	data, err := fsys.ReadFile(name)
	if hostfs.IsMissing(err) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	at := 0
	for line := range strings.Lines(string(data)) {
		at++
		if line = trimASCII(line); line != "" && line[0] != '#' && says(line) {
			return at, nil
		}
	}
	return 0, nil
}

// lock notes whether users can change a setting, by the database that locks it.
func (d *desktopReader) lock(sources []dconfSource, name string, locked int) {
	if locked == 0 {
		d.facts.Locked[name] = facts.Setting{Value: "no", Source: "no database of the profile locks it"}
		return
	}
	// The lock is gone after the next `dconf update` when no file has it.
	for _, s := range sources[1:] {
		if there, err := lockedBy([]dconfSource{{}, s}, name); err != nil || there == 0 {
			continue
		}
		entries, truncated, err := hostfs.ReadDirN(d.fsys, s.file+".d/locks", 1000)
		if err == nil && truncated {
			err = errors.New(s.file + ".d/locks has more than 1000 files")
		}
		if err != nil && !hostfs.IsMissing(err) {
			d.unknown(err, "locked."+name)
			return
		}
		for _, e := range entries {
			if e.Name()[0] == '.' || !hostfs.RegularFile(d.fsys, e) {
				continue
			}
			data, err := d.fsys.ReadFile(e.Path)
			if err != nil {
				d.unknown(err, "locked."+name)
				return
			}
			n := 0
			for line := range strings.Lines(string(data)) {
				if n++; strings.TrimSuffix(line, "\n") == name {
					d.facts.Locked[name] = facts.Setting{Value: "yes", Explicit: true, Source: e.Path + ":" + strconv.Itoa(n)}
					return
				}
			}
		}
	}
	file := sources[locked].file
	d.facts.Locked[name] = facts.Setting{Value: "no", Explicit: true, Source: file + " locks it, but no file in " + file + ".d/locks does: it is open after the next dconf update"}
}

// accounts looks for what accounts have set for themselves where nothing locks a setting.
func (d *desktopReader) accounts(ctx context.Context, users []dconfSource, open []desktopKey, greeter []dconfSource, greeterOpen []desktopKey) error {
	var skipped []string
	type place struct {
		home          string
		greeter, root bool // each has other keys to look at
	}
	seen := map[place]bool{}
	// What other accounts have for the login screen has no effect on it.
	own := slices.DeleteFunc(slices.Clone(open), func(k desktopKey) bool { return k.greeter })
	left := dconfMaxUsers
	nis, err := eachEntry(d.fsys, "/etc/passwd", 7, func(f []string, _ string) error {
		if ctx.Err() != nil {
			return nil
		}
		name, home := f[0], f[5]
		sources, keys, who := users, open, "the account "+name
		switch {
		case name == "gdm":
			sources, keys, who = greeter, greeterOpen, "the login screen"
		case f[2] == "0": // the STIG's commands are run by root, and print what root has
		case noLoginShells[f[6]]:
			return nil
		default:
			keys = own
		}
		at := place{path.Clean(home), name == "gdm", f[2] == "0"}
		if len(keys) == 0 || !path.IsAbs(home) || seen[at] {
			return nil
		}
		seen[at] = true
		if len(seen) > dconfMaxHomes || left <= 0 {
			d.partly(errors.New("there are too many databases of accounts to look at all"), keys...)
			return nil
		}
		file := path.Join(at.home, ".config/dconf", sources[0].user)
		if fi, err := d.fsys.Stat(file); err == nil {
			left -= int(min(fi.Size, dconfMaxFile))
		}
		db, err := d.open(file)
		if err != nil {
			d.partly(err, keys...)
			return nil
		}
		if db == nil {
			return nil
		}
		for _, k := range keys {
			v, err := d.value(sources, db, k, 0)
			if err != nil {
				d.partly(err, k)
				continue
			}
			d.add(k, v, who)
		}
		return nil
	}, &skipped)
	if err != nil {
		skipped = append(skipped, err.Error())
	}
	for _, why := range skipped {
		d.partly(errors.New(why), slices.Concat(open, greeterOpen)...)
	}
	if nis.unseen != "" {
		d.partly(errors.New(nis.unseen), own...)
	}
	if len(own) > 0 {
		var fields []string
		for _, k := range own {
			fields = append(fields, "others."+k.path())
		}
		d.out.Notes = directoryNote(d.fsys, "passwd", fields...)
	}
	return ctx.Err()
}

// login reads the keys of GDM that let somebody in without a password. What a tool of GDM has written for the running system counts before the file of the administrator.
func (d *desktopReader) login() {
	files := []string{gdmConf}
	if d.live {
		files = append(files, gdmRunConf)
	}
	keys := []string{"AutomaticLoginEnable", "TimedLoginEnable"}
	for _, file := range files {
		data, err := d.fsys.ReadFile(file)
		if err != nil && !hostfs.IsMissing(err) {
			d.unknown(err, "login")
			return
		}
		found := map[string]facts.Setting{}
		section, n := "", 0
		for line := range strings.Lines(string(data)) {
			n++
			if line = trimASCII(line); line == "" || line[0] == '#' {
				continue
			}
			if line[0] == '[' {
				section = line
				continue
			}
			key, value, ok := strings.Cut(line, "=")
			if key = trimASCII(key); !ok || section != "[daemon]" || !slices.Contains(keys, key) {
				continue
			}
			if value = strings.ToLower(trimASCII(value)); value != "true" && value != "false" {
				value = "another value"
			}
			found[key] = facts.Setting{Value: value, Explicit: true, Source: file + ":" + strconv.Itoa(n)}
		}
		for key, s := range found {
			// The file in /run can only make it worse: it is gone after a reboot, and what is wrong in /etc counts then.
			if file == gdmConf || s.Value != "false" && d.facts.Login[key].Value != "true" {
				d.facts.Login[key] = s
			}
		}
	}
	for _, key := range keys {
		if _, ok := d.facts.Login[key]; !ok {
			d.facts.Login[key] = facts.Setting{Source: gdmConf + " has no line for it in [daemon]"}
		}
	}
}

// notApplied compares the databases with the files that they are made from, by the second as the times of a restored or copied file can have no parts of it.
func (d *desktopReader) notApplied() {
	entries, err := d.fsys.ReadDir(dconfDB)
	if err != nil {
		if !hostfs.IsMissing(err) {
			d.unknown(err, "not_applied")
		}
		return
	}
	made := map[string]time.Time{}
	for _, e := range entries {
		if e.IsSymlink() {
			name := e.Path
			if e, err = d.fsys.Stat(name); err != nil {
				if !hostfs.IsMissing(err) {
					d.out.Partial = append(d.out.Partial, "not_applied")
					d.skip(err.Error())
				}
				continue
			}
			e.Path = name
		}
		if e.IsRegular() {
			made[e.Path] = e.ModTime
		}
	}
	for _, e := range entries {
		name, ok := strings.CutSuffix(e.Path, ".d")
		if !ok || !e.IsDir() && !e.IsSymlink() {
			continue
		}
		files, err := d.fsys.ReadDir(e.Path)
		if err == nil {
			var locks []hostfs.FileInfo
			if locks, err = d.fsys.ReadDir(e.Path + "/locks"); err == nil || hostfs.IsMissing(err) {
				files, err = append(files, locks...), nil
			}
		}
		if err != nil {
			if !hostfs.IsMissing(err) {
				d.out.Partial = append(d.out.Partial, "not_applied")
				d.skip(err.Error())
			}
			continue
		}
		// A file that was removed or renamed leaves only the time of the directory.
		if dir, err := d.fsys.Stat(e.Path); err == nil {
			dir.Path = e.Path
			files = append(files, dir)
		}
		at, there := made[name]
		for _, f := range files {
			why := ""
			switch {
			case f.Name()[0] == '.' || there && at.Unix() >= f.ModTime.Unix():
				continue
			case there:
				why = name + " is older than " + f.Path
			case f.IsDir():
				continue
			default:
				why = name + " does not exist, but " + f.Path + " does"
			}
			if len(d.facts.NotApplied) < dconfMaxNotes {
				d.facts.NotApplied = append(d.facts.NotApplied, why)
			}
			break
		}
	}
}
