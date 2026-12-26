package collect

import (
	"context"
	"errors"
	"io/fs"
	"path"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/with-developer/vmsctl/internal/engine"
	"github.com/with-developer/vmsctl/internal/hostfs"
)

// Bind is the `bind` facts: who may transfer and update the zones BIND serves,
// by the configuration that it is started with (a unit with its drop-ins and
// environment files, an init script). When several named are started, the zones of all are listed.
// named.conf can hold TSIG keys, so its files are on the denylist and
// hostfs.ReadBindConfig keeps no string from them.
type Bind struct {
	// Present is false when there is no named.conf where BIND looks for it.
	Present bool `json:"present"`
	// Started is true when something is seen that starts BIND, by any name.
	Started bool `json:"started"`
	// Installed is true when there is a program of BIND, or something that starts one.
	Installed bool `json:"installed"`
	// WithoutCryptoPolicy are the configurations whose options do not include the crypto policy of the system
	// (/etc/crypto-policies/back-ends/bind.config), as the file and what starts BIND with it.
	WithoutCryptoPolicy []string `json:"without_crypto_policy"`
	// Zones are the primary, secondary and mirror zones, with what applies to each.
	Zones []BindZone `json:"zones"`
}

// BindZone is one zone and who may transfer or update it.
type BindZone struct {
	Name string `json:"name"`
	Type string `json:"type"` // primary, master, secondary, slave or mirror
	View string `json:"view"` // "" outside a view
	// Transfer is any (everyone may transfer the zone), restricted or none. Without an allow-transfer that applies
	// to the zone it is BIND's default: any, or none when the package is known to be BIND 9.20 or later.
	Transfer string `json:"transfer"`
	// Update is any, restricted (addresses, keys or an update-policy) or none
	// (the default). Of a secondary or mirror zone it is whose updates it passes on to
	// its primary (allow-update-forwarding).
	Update string `json:"update"`
	// Local is true for the zones every installation defines for the host
	// itself (localhost, 127.in-addr.arpa, ...).
	Local bool   `json:"local"`
	Where string `json:"where"`
}

type bindCollector struct{}

func (bindCollector) Name() string          { return "bind" }
func (bindCollector) Version() int          { return 5 }
func (bindCollector) Access() engine.Access { return engine.AccessFilesystem }
func (bindCollector) Type() reflect.Type    { return reflect.TypeFor[Bind]() }

// bindPrograms are the programs of BIND, those of its other builds too.
func bindPrograms() []string {
	all := slices.Clone(namedDaemon.programs)
	for _, program := range namedDaemon.programs {
		for _, build := range namedDaemon.builds {
			all = append(all, path.Join(path.Dir(program), build))
		}
	}
	return all
}

func (bindCollector) Collect(ctx context.Context, h *hostfs.Host) (engine.Facts, error) {
	type server struct {
		hostfs.BindServer
		program string
		name    string // what starts it, "" when nothing does
	}
	started := namedDaemon.starts(ctx, h)
	b := &Bind{Started: started.found, Installed: started.found || installed(h.FS, bindPrograms()), WithoutCryptoPolicy: []string{}, Zones: []BindZone{}}
	var problems []string
	servers := []server{{program: namedDaemon.programs[0]}} // nothing starts BIND: the file says how it would be configured
	if started.found || installed(h.FS, append([]string{"/etc/bind", "/etc/named.conf"}, namedDaemon.programs...)) {
		problems = started.problems
	}
	if started.found {
		servers = nil
		b.Present = len(problems) > 0 // a configuration that is not known is one
	}
	for _, s := range started.servers {
		one := server{BindServer: hostfs.BindServer(s.options), program: s.program, name: s.name}
		if s.unit != "" {
			if one.Mounted = chrootMounts(started.units, s.unit, one.Root); one.Root == "" { // named goes to the new root itself
				one.Dir = started.units.load(s.unit).dir
			}
		}
		known := false
		if one.Prefixes, known = installPrefixes(h.FS, s.program); !known && one.File == "" {
			problems = append(problems, "which configuration file the BIND of "+s.name+" reads was decided when it was built")
		}
		servers = append(servers, one)
	}
	seen := map[BindZone]bool{}
	for _, s := range servers {
		version := sync.OnceValues(func() (int, int) { return bindVersions(ctx, h, s.program) })
		s.Patterns = func() (yes, known bool) {
			oldest, newest := version()
			return oldest >= 9017, oldest >= 9017 || oldest > 0 && newest < 9017
		}
		cfg, err := hostfs.ReadBindConfig(h.FS, s.BindServer)
		switch {
		case errors.Is(err, fs.ErrPermission):
			return engine.Facts{}, errors.New("BIND's configuration cannot be read (run vmsctl as root)")
		case err != nil && s.name == "":
			return engine.Facts{}, err
		case err != nil:
			b.Present, problems = true, append(problems, "the configuration of the BIND of "+s.name+" cannot be read: "+err.Error())
			continue
		case !cfg.Present && s.name != "":
			b.Present = b.Present || s.File != ""
			problems = append(problems, "there is no configuration where the BIND of "+s.name+" looks for it")
		}
		b.Present = b.Present || cfg.Present
		problems = append(problems, cfg.Skipped...)
		if cfg.Present && !cfg.CryptoPolicy {
			where := cfg.File
			if s.name != "" {
				where += " of " + s.name
			}
			if !slices.Contains(b.WithoutCryptoPolicy, where) {
				b.WithoutCryptoPolicy = append(b.WithoutCryptoPolicy, where)
			}
		}
		for _, z := range cfg.Zones {
			if z.Transfer == "" {
				// The default: nobody since BIND 9.20.0, and everybody before, or when the version is not known.
				z.Transfer = "any"
				if oldest, _ := version(); oldest >= 9020 {
					z.Transfer = "none"
				}
			}
			if z := BindZone(z); !seen[z] {
				seen[z], b.Zones = true, append(b.Zones, z)
			}
		}
	}
	f := engine.Facts{Value: b, Complete: true, Skipped: problems}
	if len(problems) > 0 {
		f.Partial = []string{"without_crypto_policy", "zones"}
	}
	if err := programsMounted(h); err != nil && !b.Installed {
		f.Unknown, f.Skipped = []string{"installed"}, append(f.Skipped, err.Error())
	}
	return f, nil
}

// namedDaemon is the server of BIND.
var namedDaemon = daemon[namedOptions]{
	name: "named", what: "BIND", services: []string{"named", "bind9", "bind", "named-chroot", "named-sdb", "named-sdb-chroot", "named-pkcs11"},
	builds:   []string{"named-sdb", "named-pkcs11"}, // of Red Hat
	programs: []string{"/usr/sbin/named", "/usr/local/sbin/named"},
	parse:    parseNamedOptions, script: namedScriptArgs,
}

// namedOptions are the options of named that decide its configuration.
type namedOptions hostfs.BindServer

// parseNamedOptions reads the arguments of named as its getopt does (named(8)): those of BIND 9.11 to 9.21.
func parseNamedOptions(args []commandArg) (o namedOptions, server bool, problem string) {
	at := func(what string, a commandArg) string { return what + " at " + a.source }
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a.open == 0 || len(a.text) < 2 || a.text[0] != '-' || a.text == "--" {
			return o, true, at("an argument that is not known", a)
		}
		for j := 1; j < len(a.text); j++ {
			if a.open >= 0 && a.open <= j {
				return o, true, at("an option that is not known", a)
			}
			flag := a.text[j]
			switch {
			case strings.IndexByte("46fFgs", flag) >= 0:
				continue
			case flag == 'v' || flag == 'V':
				return o, false, ""
			case strings.IndexByte("AcdDEiLlMmNnpPSTtUuxX", flag) < 0:
				return o, true, at("an option that vmsctl does not know", a)
			}
			// The rest of the word is the option's argument, or the next word is.
			v := commandArg{text: a.text[j+1:], open: a.open - j - 1, source: a.source}
			if v.text == "" {
				if i++; i == len(args) {
					return o, true, at("an option without its argument", a)
				}
				v = args[i]
			}
			if flag == 'c' || flag == 't' {
				switch {
				case v.open >= 0:
					return o, true, at("a path that is not known", v)
				case !path.IsAbs(v.text):
					return o, true, at("a path that does not begin with a slash", v)
				case flag == 'c':
					o.File = path.Clean(v.text)
				default:
					o.Root = path.Clean(v.text)
				}
			} else if v.open == 0 { // a variable that is a word of its own can hold more words
				return o, true, at("an option with a value that is not known", v)
			}
			break
		}
	}
	return o, true, ""
}

// namedDefaults are the settings of /etc/default/named that do not change how BIND is configured.
var namedDefaults = regexp.MustCompile(`^(export )?RESOLVCONF=("[^"$\\` + "`" + `]*"|'[^']*'|\w*)$`)

// namedScriptArgs reads the options that the init script of Debian and Ubuntu passes to named: those of a variable that it takes from a file.
func namedScriptArgs(fsys hostfs.FS, script string, text []byte) (args []commandArg, unknown string) {
	if !packagedScript(text, "2a30085ad229008f4fbde1224fe65b3d1c33f05dc87eb9107700cb35b11fb229", "23cb5c27b9cecdf8dd334b3e5bce123cb9fd4ea19389516f28ccbcca65bd061a") {
		return nil, script + " is not the packaged one"
	}
	return defaultsArgs(fsys, "/etc/default/named", "OPTIONS", namedDefaults)
}

// chrootMounts returns the files and directories that Red Hat's setup-named-chroot.sh puts below the root directory of a unit's named
// before it starts: those of a list, when they are missing or empty there.
func chrootMounts(units *unitFiles, unit, root string) (mounted []string) {
	if root == "" {
		return nil
	}
	s := units.load(unit)
	for _, u := range slices.Concat([]string{unit}, s.requires, s.wants) {
		for _, c := range units.commands(u) {
			if path.Base(c.program) != "setup-named-chroot.sh" || c.problem != "" || len(c.args) < 2 || slices.ContainsFunc(c.args, func(a commandArg) bool { return a.open >= 0 }) ||
				path.Clean(c.args[0].text) != root || c.args[1].text != "on" {
				continue
			}
			list := "/etc/named-chroot.files"
			if len(c.args) > 2 {
				list = c.args[2].text
			}
			data, err := units.fsys.ReadFile(list)
			if err != nil {
				continue // the files are then looked for below the root directory, and one that is missing there makes a problem
			}
			for line := range strings.Lines(string(data)) {
				if line = strings.TrimSpace(line); path.IsAbs(line) {
					mounted = append(mounted, path.Clean(line))
				}
			}
		}
	}
	return mounted
}

var (
	// bindPackages are the packages that have /usr/sbin/named: bind9 of Debian, bind of the others, and bind9.18 and the like of Red Hat.
	bindPackages = regexp.MustCompile(`^bind(9(\.[0-9]+|-next)?)?$`)
	bindVersion  = regexp.MustCompile(`^(?:[0-9]+:)?([0-9]+)\.([0-9]+)\.[0-9]`)
)

// bindVersions returns the oldest and the newest version that the packages of a named have, 9018 for BIND 9.18, or 0 when it is not known.
// Only the package of the program tells it, so the program has to be where that has it, and no link to another one.
func bindVersions(ctx context.Context, h *hostfs.Host, program string) (oldest, newest int) {
	if _, err := h.FS.ReadLink(program); err == nil || program != "/usr/sbin/named" {
		return 0, 0
	}
	f, err := packagesCollector{}.Collect(ctx, h)
	if err != nil || !f.Complete {
		return 0, 0
	}
	for name, instances := range f.Value.(*Packages).Installed {
		if !bindPackages.MatchString(name) {
			continue
		}
		for _, p := range instances {
			v := bindVersion.FindStringSubmatch(p.Version)
			if v == nil || p.State != "installed" {
				return 0, 0
			}
			major, _ := strconv.Atoi(v[1])
			minor, _ := strconv.Atoi(v[2])
			version := major*1000 + min(minor, 999)
			if oldest == 0 || version < oldest {
				oldest = version
			}
			newest = max(newest, version)
		}
	}
	return oldest, newest
}
