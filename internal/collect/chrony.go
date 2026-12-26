package collect

import (
	"context"
	"errors"
	"io/fs"
	"path"
	"reflect"
	"slices"
	"strconv"
	"strings"

	"github.com/with-developer/vmsctl/internal/engine"
	"github.com/with-developer/vmsctl/internal/facts"
	"github.com/with-developer/vmsctl/internal/hostfs"
)

// Chrony are the `chrony` facts: lines of /etc/chrony.conf and the files that it includes.
type Chrony struct {
	// Present is false when there is neither /etc/chrony.conf nor /usr/sbin/chronyd.
	Present bool `json:"present"`
	// Settings are the ports that chronyd opens: port (for time clients) and cmdport (for chronyc over the network). Of several lines the last one that chronyd
	// reads counts. A setting without a line has an empty value and explicit false.
	Settings map[string]facts.Setting `json:"settings"`
}

const (
	chronyConf     = "/etc/chrony.conf"
	chronyMaxFiles = 100
	chronyMaxDepth = 8
	chronySpace    = " \t\r\n\v\f"
)

type chronyCollector struct{}

func (chronyCollector) Name() string          { return "chrony" }
func (chronyCollector) Version() int          { return 1 }
func (chronyCollector) Access() engine.Access { return engine.AccessFilesystem }
func (chronyCollector) Type() reflect.Type    { return reflect.TypeFor[Chrony]() }

func (chronyCollector) Collect(ctx context.Context, h *hostfs.Host) (engine.Facts, error) {
	c := &Chrony{Settings: map[string]facts.Setting{}}
	for _, name := range []string{"port", "cmdport"} {
		c.Settings[name] = facts.Setting{Source: "no line of " + chronyConf + " or a file that it includes sets " + name}
	}
	f := engine.Facts{Value: c, Complete: true}
	_, err := h.FS.Lstat(chronyConf)
	c.Present = !hostfs.IsMissing(err) || isFile(h.FS, "/usr/sbin/chronyd")
	if h.Image || !c.Present {
		return f, nil
	}
	r := &chronyReader{fsys: h.FS, settings: c.Settings}
	problem := ""
	if err == nil {
		problem = r.file(chronyConf, 0)
	}
	if problem == "" {
		units := newServiceReader(ctx, h)
		units.units()
		if problem = units.unitFiles.ownDaemonConfig("chronyd.service", "chronyd", chronyConf, "46dnmrRsUx", "FlLPtu"); problem == "" && len(units.skipped) > 0 {
			problem = units.skipped[0]
		}
	}
	if problem != "" {
		f.Complete, f.Skipped = false, []string{problem}
	}
	return f, nil
}

type chronyReader struct {
	fsys     hostfs.FS
	settings map[string]facts.Setting
	files    int
}

// file reads a file as chronyd does, and returns why that cannot be done. The value of another directive is in no error: it can be the name of a key.
func (r *chronyReader) file(name string, depth int) (problem string) {
	r.files++
	data, err := r.fsys.ReadFile(name)
	switch {
	case errors.Is(err, fs.ErrPermission):
		return name + " cannot be read (run vmsctl as root)"
	case err != nil:
		return name + " cannot be read"
	case r.files > chronyMaxFiles || depth > chronyMaxDepth:
		return name + ": too many files that include others"
	}
	n := 0
	for line := range strings.Lines(string(data)) {
		n++
		words := strings.FieldsFunc(line, func(c rune) bool { return strings.ContainsRune(chronySpace, c) })
		if len(words) == 0 || strings.ContainsAny(words[0][:1], "!;#%") {
			continue
		}
		where := name + ":" + strconv.Itoa(n)
		var files []string
		switch directive := strings.ToLower(words[0]); directive {
		case "port", "cmdport":
			value := facts.Invalid("not a port, so chronyd does not start")
			if len(words) == 2 {
				if port, err := strconv.ParseInt(words[1], 10, 32); err == nil {
					value = strconv.FormatInt(port, 10)
				}
			}
			r.settings[directive] = facts.Setting{Value: value, Explicit: true, Source: where}
		case "include":
			var problems []string
			if len(words) == 2 {
				files, problems, err = hostfs.Glob(r.fsys, words[1])
			}
			if len(words) != 2 || err != nil || len(problems) > 0 || len(files) == 0 && !hostfs.HasMeta(words[1]) {
				return where + ": the files that it includes cannot be read"
			}
		case "confdir":
			// Of files with one name, that of the first directory counts.
			seen := map[string]string{}
			for _, dir := range words[1:] {
				if path.IsAbs(dir) && !strings.Contains(dir, "..") { // after a link, .. is not what Clean makes of it
					dir = path.Clean(dir)
				}
				entries, err := r.fsys.ReadDir(dir)
				if err != nil && !errors.Is(err, fs.ErrNotExist) {
					return where + ": a directory that it names cannot be read"
				}
				for _, e := range entries {
					if base := path.Base(e.Path); strings.HasSuffix(base, ".conf") && base[0] != '.' && seen[base] == "" {
						seen[base] = e.Path
					}
				}
			}
			for _, base := range slices.Sorted(mapsKeys(seen)) {
				files = append(files, seen[base])
			}
		}
		for _, file := range files {
			if problem := r.file(file, depth+1); problem != "" {
				return problem
			}
		}
	}
	return ""
}
