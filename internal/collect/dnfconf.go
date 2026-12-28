package collect

import (
	"cmp"
	"context"
	"errors"
	"path"
	"reflect"
	"regexp"
	"slices"
	"strings"

	"github.com/with-developer/vmsctl/internal/engine"
	"github.com/with-developer/vmsctl/internal/facts"
	"github.com/with-developer/vmsctl/internal/hostfs"
)

// DNF are the `dnf` facts: what dnf checks when it installs a package. Nothing else of its configuration is here, as a repository can have a password in its address.
type DNF struct {
	// Present is false without /etc/dnf/dnf.conf and without the program.
	Present bool `json:"present"`
	// Settings are gpgcheck, localpkg_gpgcheck and clean_requirements_on_remove in [main] of /etc/dnf/dnf.conf: "yes", "no", or that it is no boolean, and dnf then takes the default. A
	// setting without a line has an empty value and explicit false.
	Settings map[string]facts.Setting `json:"settings"`
	// Repositories are the sections of dnf.conf and of the .repo files for repositories, also those that are turned off. A repository that is in two files is there twice.
	Repositories []DNFRepository `json:"repositories"`
}

// DNFRepository is a section for a repository.
type DNFRepository struct {
	ID string `json:"id"` // "" for a name that dnf does not take
	// GPGCheck is as in Settings; "" without a line, where that of [main] counts.
	GPGCheck string `json:"gpgcheck"`
	Source   string `json:"source"` // the line, or the file
}

// dnfReposDirs are the directories that dnf looks in when reposdir does not say otherwise.
var dnfReposDirs = []string{"/etc/yum.repos.d", "/etc/yum/repos.d", "/etc/distro.repos.d"}

const (
	dnfMaxRepoFiles = 1000
	dnfOddBlank     = " has a vertical tab or a form feed, which dnf takes for a part of a value"
)

// dnfRepoID is what dnf takes as the name of a repository, with variables such as $releasever.
var dnfRepoID = regexp.MustCompile(`^[A-Za-z0-9_.:${}-]{1,200}$`)

type dnfCollector struct{}

func (dnfCollector) Name() string          { return "dnf" }
func (dnfCollector) Version() int          { return 1 }
func (dnfCollector) Access() engine.Access { return engine.AccessFilesystem }
func (dnfCollector) Type() reflect.Type    { return reflect.TypeFor[DNF]() }

func (dnfCollector) Collect(ctx context.Context, h *hostfs.Host) (engine.Facts, error) {
	d := &DNF{Settings: map[string]facts.Setting{}, Repositories: []DNFRepository{}}
	f := engine.Facts{Value: d, Complete: true}
	data, err := h.FS.ReadFile(dnfConf)
	if d.Present = !hostfs.IsMissing(err) || installed(h.FS, []string{"/usr/bin/dnf", "/usr/bin/dnf-3"}); !d.Present {
		return f, nil
	}
	conf, ok := parseINI(dnfConf, string(data), false)
	switch {
	case err != nil && !hostfs.IsMissing(err):
		return engine.Facts{}, err
	case !ok:
		return engine.Facts{}, errors.New(dnfConf + " has a line that dnf does not take, so dnf does not start")
	case strings.ContainsAny(string(data), "\v\f"):
		return engine.Facts{}, errors.New(dnfConf + dnfOddBlank)
	}
	for _, name := range []string{"gpgcheck", "localpkg_gpgcheck", "clean_requirements_on_remove"} {
		s := facts.Setting{Source: "no line in [main] of " + dnfConf + " sets " + name}
		if v, ok := conf["main"][name]; ok {
			s = facts.Setting{Value: dnfBoolean(v.text), Explicit: true, Source: v.source}
		}
		d.Settings[name] = s
	}
	partial := func(why string) {
		f.Partial = []string{"repositories"}
		if len(f.Skipped) < maxRhostsProblems {
			f.Skipped = append(f.Skipped, why)
		}
	}
	d.repositories(dnfConf, conf)
	dirs := dnfReposDirs
	if v, ok := conf["main"]["reposdir"]; ok {
		value := v.text
		if n := len(value); n > 2 && (value[0] == '\'' || value[0] == '"') && value[0] == value[n-1] {
			value = value[1 : n-1]
		}
		if dirs = strings.FieldsFunc(value, func(c rune) bool { return strings.ContainsRune(", \t\n", c) }); slices.ContainsFunc(dirs, func(dir string) bool {
			return !path.IsAbs(dir) || strings.ContainsAny(dir, `$*?[]"'\`) || strings.Contains(dir, "..")
		}) || len(dirs) == 0 {
			partial(v.source + ": reposdir has a value that is not followed")
			dirs = nil
		}
	}
	files := 0
	for _, dir := range dirs {
		entries, err := h.FS.ReadDir(path.Clean(dir))
		if err != nil && !hostfs.IsMissing(err) {
			partial(err.Error())
		}
		for _, e := range entries {
			if name := e.Name(); name[0] == '.' || !strings.HasSuffix(name, ".repo") {
				continue
			}
			if files++; files > dnfMaxRepoFiles || ctx.Err() != nil {
				partial("there are more files with repositories than are read")
				return f, nil
			}
			data, err := h.FS.ReadFile(e.Path)
			if err != nil {
				partial(err.Error())
				continue
			}
			conf, ok := parseINI(e.Path, string(data), false)
			if !ok {
				partial(e.Path + " has a line that dnf does not take, so dnf passes over the file")
				continue
			}
			if strings.ContainsAny(string(data), "\v\f") {
				partial(e.Path + dnfOddBlank)
				continue
			}
			d.repositories(e.Path, conf)
		}
	}
	return f, nil
}

// repositories adds the repositories of a file, in the order of their names.
func (d *DNF) repositories(file string, conf map[string]map[string]iniValue) {
	for _, id := range slices.Sorted(mapsKeys(conf)) {
		if id == "main" {
			continue
		}
		r := DNFRepository{ID: id, Source: file}
		if v, ok := conf[id]["gpgcheck"]; ok {
			r.GPGCheck, r.Source = dnfBoolean(v.text), v.source
		}
		if !dnfRepoID.MatchString(id) {
			r.ID = ""
		}
		d.Repositories = append(d.Repositories, r)
	}
}

// dnfBoolean is a value as "yes" or "no", and says so when it is neither, without the value.
func dnfBoolean(v string) string {
	switch b := dnfTool.boolean(v); b {
	case "yes", "no":
		return b
	}
	return facts.Invalid("not a boolean, so dnf passes over the line")
}

// --- NetworkManager ---------------------------------------------------------

// NetworkManager are the `network_manager` facts: how it writes /etc/resolv.conf.
type NetworkManager struct {
	// Present is false without the program.
	Present bool `json:"present"`
	// Settings has dns, the key of [main] that `NetworkManager --print-config` shows: default, none, systemd-resolved, dnsmasq, unbound, dnsconfd, or that it is another word. It has an empty value
	// and explicit false when no file sets it.
	Settings map[string]facts.Setting `json:"settings"`
}

const (
	nmDir     = "/etc/NetworkManager"
	nmConf    = nmDir + "/NetworkManager.conf"
	nmOldConf = nmDir + "/nm-system-settings.conf"
	nmIntern  = "/var/lib/NetworkManager/NetworkManager-intern.conf"
	nmProgram = "/usr/sbin/NetworkManager"
)

type networkManagerCollector struct{}

func (networkManagerCollector) Name() string          { return "network_manager" }
func (networkManagerCollector) Version() int          { return 1 }
func (networkManagerCollector) Access() engine.Access { return engine.AccessFilesystem }
func (networkManagerCollector) Type() reflect.Type    { return reflect.TypeFor[NetworkManager]() }

func (networkManagerCollector) Collect(ctx context.Context, h *hostfs.Host) (engine.Facts, error) {
	n := &NetworkManager{Present: installed(h.FS, []string{nmProgram}), Settings: map[string]facts.Setting{}}
	f := engine.Facts{Value: n, Complete: true}
	if !n.Present || h.Image {
		return f, nil
	}
	dns, problem := networkManagerDNS(h.FS)
	if problem == "" {
		units := newServiceReader(ctx, h)
		units.units()
		problem = units.unitFiles.onlyOptions("NetworkManager.service", "NetworkManager", nmConf, "--no-daemon", "-n", "--debug", "-d")
	}
	if problem != "" {
		f.Unknown, f.Skipped = []string{"settings.dns"}, []string{problem}
		return f, nil
	}
	n.Settings["dns"] = dns
	return f, nil
}

// networkManagerDNS reads dns as NetworkManager does: the files of /usr/lib/NetworkManager/conf.d and /run/NetworkManager/conf.d, then NetworkManager.conf, then those of /etc/NetworkManager/conf.d,
// each directory by name. A file hides those of the same name in the directories before its own, and the last line counts.
func networkManagerDNS(fsys hostfs.FS) (dns facts.Setting, problem string) {
	dns = facts.Setting{Source: "no line in [main] of " + nmConf + " or its drop-ins sets dns"}
	if _, err := fsys.Lstat(nmOldConf); !hostfs.IsMissing(err) {
		return dns, nmOldConf + " is there, which NetworkManager reads in place of " + nmConf
	}
	var files []string
	hidden := map[string]bool{}
	for _, dir := range []string{nmDir + "/conf.d", "", "/run/NetworkManager/conf.d", "/usr/lib/NetworkManager/conf.d"} { // the last that is read first
		if dir == "" {
			files = append(files, nmConf)
			continue
		}
		entries, err := fsys.ReadDir(dir)
		if err != nil && !hostfs.IsMissing(err) {
			return dns, err.Error()
		}
		slices.SortFunc(entries, func(a, b hostfs.FileInfo) int { return cmp.Compare(b.Name(), a.Name()) })
		for _, e := range entries {
			if name := e.Name(); strings.HasSuffix(name, ".conf") && !hidden[name] {
				hidden[name] = true
				files = append(files, e.Path)
			}
		}
	}
	slices.Reverse(files)
	for _, file := range append(files, nmIntern) {
		data, err := fsys.ReadFile(file)
		if hostfs.IsMissing(err) && (file == nmConf || file == nmIntern) {
			continue
		}
		if err != nil {
			return dns, err.Error()
		}
		lines, conditional, ok := keyFileLines(file, string(data), "main")
		if !ok {
			return dns, file + " has a line that NetworkManager does not take, so it does not start"
		}
		for _, l := range lines {
			switch key := l.key; {
			case file == nmIntern && (key == "dns" || key == ".was.dns"):
				return dns, file + " can change dns, which is not followed"
			case key == "dns+", key == "dns-":
				return dns, l.source + ": a change of dns that is not followed"
			case key != "dns":
			case conditional && file != nmConf:
				return dns, l.source + ": whether the file counts depends on its section [.config], which is not followed"
			default:
				value := l.value
				if !slices.Contains([]string{"default", "none", "systemd-resolved", "dnsmasq", "unbound", "dnsconfd"}, value) {
					value = facts.Invalid("a word that NetworkManager does not know")
				}
				dns = facts.Setting{Value: value, Explicit: true, Source: l.source}
			}
		}
	}
	return dns, ""
}
