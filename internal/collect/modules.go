package collect

import (
	"bytes"
	"context"
	"path"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/with-developer/vmsctl/internal/engine"
	"github.com/with-developer/vmsctl/internal/facts"
	"github.com/with-developer/vmsctl/internal/hostfs"
)

// Modules are the `modules` facts: whether the configuration of modprobe keeps some modules of the kernel from being loaded, and whether they are loaded.
// The modules are atm, bluetooth, can, cramfs, firewire-core, sctp, tipc and usb-storage. A module that is built into the kernel is not one that can be kept out.
type Modules struct {
	// Install is the program that modprobe runs in place of loading the module: /bin/false or /bin/true, "another command" (which is not shown), or "" and
	// explicit false without a line. Of several lines the first counts, in the order of the names of the files. The source is a line in /etc/modprobe.d when one there says the same.
	Install map[string]facts.Setting `json:"install"`
	// Blacklist is "yes" when a line keeps the module from being loaded for a device or an alias, with the source as above, and "no" without one.
	Blacklist map[string]facts.Setting `json:"blacklist"`
	// Loaded says whether the running kernel has the module ("yes" or "no"). Empty for a mounted root.
	Loaded map[string]facts.Setting `json:"loaded"`
}

// kernelModules are the modules that the facts have.
var kernelModules = []string{"atm", "bluetooth", "can", "cramfs", "firewire-core", "sctp", "tipc", "usb-storage"}

// modprobeDirs are where modprobe reads its configuration, in the order of precedence: a file hides those with its name in the later ones. (kmod 28; newer
// versions have /usr/local/lib/modprobe.d too.)
var modprobeDirs = []string{"/etc/modprobe.d", "/run/modprobe.d", "/usr/lib/modprobe.d", "/lib/modprobe.d"}

// noModule are the commands that load nothing.
var noModule = map[string]string{"/bin/false": "/bin/false", "/usr/bin/false": "/bin/false", "/bin/true": "/bin/true", "/usr/bin/true": "/bin/true"}

type modulesCollector struct{}

func (modulesCollector) Name() string          { return "modules" }
func (modulesCollector) Version() int          { return 1 }
func (modulesCollector) Access() engine.Access { return engine.AccessFilesystem }
func (modulesCollector) Type() reflect.Type    { return reflect.TypeFor[Modules]() }

func (modulesCollector) Collect(_ context.Context, h *hostfs.Host) (engine.Facts, error) {
	m := &Modules{Install: map[string]facts.Setting{}, Blacklist: map[string]facts.Setting{}, Loaded: map[string]facts.Setting{}}
	f := engine.Facts{Value: m, Complete: true}
	if h.Image { // it has no kernel of its own
		return f, nil
	}
	lines, problems := modprobeLines(h.FS)
	if len(problems) > 0 {
		f.Unknown, f.Skipped = append(f.Unknown, "install", "blacklist"), append(f.Skipped, problems...)
	}
	inEtc := func(l modprobeLine) bool { return strings.HasPrefix(l.source, modprobeDirs[0]+"/") }
	for _, name := range kernelModules {
		m.Install[name] = facts.Setting{Source: "no line of modprobe.d has install for " + name}
		m.Blacklist[name] = facts.Setting{Value: "no", Explicit: true, Source: "no line of modprobe.d has blacklist for " + name}
		plain := moduleName(name)
		var install, blacklist []modprobeLine
		for _, l := range lines {
			switch {
			case l.key == "install" && moduleMatches(l.module, plain, noModule[l.value] == ""):
				install = append(install, l)
			case l.key == "blacklist" && l.module == plain:
				blacklist = append(blacklist, l)
			}
		}
		if len(install) > 0 {
			l := install[0]
			// A line in /etc that says the same shows that somebody decided it for this host.
			if i := slices.IndexFunc(install, func(o modprobeLine) bool { return inEtc(o) && noModule[o.value] != "" }); i >= 0 && noModule[l.value] != "" {
				l = install[i]
			}
			value := noModule[l.value]
			if value == "" {
				value = "another command"
			}
			m.Install[name] = facts.Setting{Value: value, Explicit: true, Source: l.source}
		}
		if len(blacklist) > 0 {
			l := blacklist[max(0, slices.IndexFunc(blacklist, inEtc))]
			m.Blacklist[name] = facts.Setting{Value: "yes", Explicit: true, Source: l.source}
		}
	}
	if !h.Live {
		return f, nil
	}
	const file = "/proc/modules"
	data, err := h.FS.ReadFile(file)
	if err != nil && !hostfs.IsMissing(err) { // a kernel without modules has no such file
		f.Unknown, f.Skipped = append(f.Unknown, "loaded"), append(f.Skipped, err.Error())
		return f, nil
	}
	loaded := map[string]bool{}
	for line := range bytes.Lines(data) {
		if words := fieldsASCII(string(line)); len(words) > 0 {
			loaded[words[0]] = true
		}
	}
	for _, name := range kernelModules {
		s := facts.Setting{Value: "no", Explicit: true, Source: file}
		if loaded[moduleName(name)] {
			s.Value = "yes"
		}
		m.Loaded[name] = s
	}
	return f, nil
}

// modprobeLine is one install or blacklist line.
type modprobeLine struct{ key, module, value, source string }

// modprobeLines reads the configuration in the order in which modprobe does.
func modprobeLines(fsys hostfs.FS) (lines []modprobeLine, problems []string) {
	files := map[string]string{}
	for _, dir := range modprobeDirs {
		entries, err := fsys.ReadDir(dir)
		if err != nil {
			if !hostfs.IsMissing(err) {
				problems = append(problems, err.Error())
			}
			continue
		}
		for _, e := range entries {
			name := e.Name()
			if ext := path.Ext(name); (ext == ".conf" || ext == ".alias") && name[0] != '.' && files[name] == "" {
				files[name] = e.Path
			}
		}
	}
	for _, name := range slices.Sorted(mapsKeys(files)) {
		file := files[name]
		if target, err := fsys.ReadLink(file); err == nil && isDevNull(path.Dir(file), target) {
			continue
		}
		data, err := fsys.ReadFile(file)
		if err != nil {
			if !hostfs.IsMissing(err) {
				problems = append(problems, err.Error())
			}
			continue
		}
		for _, l := range unwrapLines(data) {
			key, rest := cutBlank(l.text)
			module, value := cutBlank(rest)
			if module != "" && (key == "blacklist" || key == "install" && value != "") {
				value, _, _ = strings.Cut(value, " #") // a comment of the shell
				lines = append(lines, modprobeLine{key, moduleName(module), strings.TrimSpace(value), file + ":" + strconv.Itoa(l.line)})
			}
		}
	}
	return lines, problems
}

// cutBlank splits text after its first word.
func cutBlank(text string) (word, rest string) {
	text = strings.TrimLeft(text, " \t")
	if i := strings.IndexAny(text, " \t"); i >= 0 {
		return text[:i], strings.TrimLeft(text[i:], " \t")
	}
	return text, ""
}

type textLine struct {
	text string
	line int // where it starts
}

// unwrapLines puts the lines together that end in a backslash, and drops every other backslash, as modprobe does (compared with kmod 28). A comment line goes on
// in the same way.
func unwrapLines(data []byte) (out []textLine) {
	var text strings.Builder
	start, n := 1, 0
	open := false
	for line := range bytes.Lines(data) {
		n++
		if !open {
			start = n
		}
		open = false
		s := strings.TrimSuffix(string(line), "\n")
		for i := 0; i < len(s); i++ {
			if s[i] == '\\' {
				if i++; i == len(s) {
					open = true
					break
				}
			}
			text.WriteByte(s[i])
		}
		if !open {
			out = append(out, textLine{text.String(), start})
			text.Reset()
		}
	}
	if text.Len() > 0 {
		out = append(out, textLine{text.String(), start})
	}
	return out
}

// moduleName is the name of a module as the kernel has it.
func moduleName(name string) string { return strings.ReplaceAll(name, "-", "_") }

var bracketRe = regexp.MustCompile(`\[[^]]+\]`)

// moduleMatches reports whether an install line, whose name can be a pattern, is for a module. What is in brackets in a pattern is not looked at: they
// match any letter when the line may load the module, and none otherwise.
func moduleMatches(pattern, name string, loads bool) bool {
	if strings.Contains(pattern, "[") {
		if !loads {
			return false
		}
		pattern = bracketRe.ReplaceAllString(pattern, "?")
	}
	ok, err := path.Match(pattern, name)
	return ok && err == nil
}
