package collect

import (
	"cmp"
	"context"
	"errors"
	"io/fs"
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

// Chrony are the `chrony` facts: lines of /etc/chrony.conf and the files that it includes.
type Chrony struct {
	// Present is false when there is neither /etc/chrony.conf nor /usr/sbin/chronyd.
	Present bool `json:"present"`
	// Settings are the ports that chronyd opens: port (for time clients) and cmdport (for chronyc over the network). Of several lines the last one that chronyd
	// reads counts. A setting without a line has an empty value and explicit false.
	Settings map[string]facts.Setting `json:"settings"`
	// Sources are the lines for time servers (server, pool and peer), also those in the files of a sourcedir, where the servers that DHCP gives are. At most 200.
	Sources []ChronySource `json:"sources"`
	// SourceProblems say why chronyd may not compare the clock with a server every day, one sentence each: no line `server` that it takes the time from, or a line without maxpoll (the default is 10) or with
	// one above 16. It is partial when chronyd does not start with a line of the configuration, or asks a server only when somebody says so (offline).
	SourceProblems []string `json:"source_problems"`
}

// ChronySource is a line for a time server.
type ChronySource struct {
	Kind string `json:"kind"` // server, pool or peer
	Name string `json:"name"` // "" with a problem
	// MaxPoll is the longest time between two questions, as a power of two in seconds: 16 is about 18 hours. A minpoll that is higher counts. It is -1 when the line does not set maxpoll.
	MaxPoll int64 `json:"max_poll"`
	// NoSelect is true for a server that chronyd asks and never takes the time from.
	NoSelect bool `json:"no_select"`
	// Problem says why chronyd does not start with the line, "" when it does.
	Problem string `json:"problem"`
	Source  string `json:"source"`
}

const (
	chronyConf       = "/etc/chrony.conf"
	chronyMaxFiles   = 100
	chronyMaxDepth   = 8
	chronyMaxSources = 200
	chronyMaxLine    = 2048 // of a file of a sourcedir
	chronySpace      = " \t\r\n\v\f"
)

type chronyCollector struct{}

func (chronyCollector) Name() string          { return "chrony" }
func (chronyCollector) Version() int          { return 2 }
func (chronyCollector) Access() engine.Access { return engine.AccessFilesystem }
func (chronyCollector) Type() reflect.Type    { return reflect.TypeFor[Chrony]() }

func (chronyCollector) Collect(ctx context.Context, h *hostfs.Host) (engine.Facts, error) {
	c := &Chrony{Settings: map[string]facts.Setting{}, Sources: []ChronySource{}, SourceProblems: []string{}}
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
		c.Sources = append(c.Sources, r.sources...)
		if problem == "" && r.tooMany {
			problem = "there are more lines for time servers than are read"
		}
	}
	if r.unsure != "" {
		f.Partial, f.Skipped = []string{"source_problems"}, []string{r.unsure}
	}
	c.SourceProblems = append(c.SourceProblems, sourceProblems(c.Sources, problem == "" && r.unsure == "")...)
	if problem == "" {
		units := newServiceReader(ctx, h)
		units.units()
		if problem = units.unitFiles.ownDaemonConfig("chronyd.service", "chronyd", chronyConf, "46dnmrRsUx", "FlLPtu"); problem == "" && len(units.skipped) > 0 {
			problem = units.skipped[0]
		}
		if problem != "" { // chronyd may read none of these lines
			c.Sources, c.SourceProblems = []ChronySource{}, []string{}
		}
	}
	if problem != "" {
		f.Complete, f.Skipped = false, append(f.Skipped, problem)
	}
	return f, nil
}

type chronyReader struct {
	fsys     hostfs.FS
	settings map[string]facts.Setting
	sources  []ChronySource
	tooMany  bool
	unsure   string // the first line that chronyd does not start with, or that may keep it from asking a server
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
		words := chronyWords(line)
		if len(words) == 0 {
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
			if strings.HasPrefix(value, facts.InvalidPrefix) {
				r.notSure(where + ": " + directive + " is no number, so chronyd does not start")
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
			if dir := path.Dir(words[1]); len(files) == 0 { // chronyd starts when nothing in the directory has such a name, and not without the directory
				if fi, err := r.fsys.Stat(dir); hostfs.HasMeta(dir) || err != nil || !fi.IsDir() {
					r.notSure(where + ": the directory of the files that it includes is not there, so chronyd does not start")
				}
			}
		case "confdir":
			if files, problem = r.directories(words[1:], ".conf", where); problem != "" {
				return problem
			}
		case "sourcedir":
			if files, problem = r.directories(words[1:], ".sources", where); problem != "" {
				return problem
			}
			for _, file := range files {
				if problem := r.sourceFile(file); problem != "" {
					return problem
				}
			}
			files = nil
		case "server", "pool", "peer":
			if s := r.source(words, where); s.Problem != "" {
				r.notSure("the line `" + s.Kind + "` (" + where + "): " + s.Problem)
			}
		default:
			if !chronyDirectives[directive] {
				r.notSure(where + ": a directive that vmsctl does not know, and chronyd does not start with one that it does not know")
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

func (r *chronyReader) notSure(why string) { r.unsure = cmp.Or(r.unsure, why) }

// chronyDirectives are those that chronyd 4.8 knows besides the ones that are read here.
var chronyDirectives = wordSet(`acquisitionport allow authselectmode bindacqaddress bindacqdevice bindaddress bindcmdaddress bindcmddevice binddevice broadcast clientloglimit clockprecision cmdallow cmddeny
	cmdratelimit combinelimit commandkey corrtimeratio deny driftfile dscp dumpdir dumponexit fallbackdrift generatecommandkey hwclockfile hwtimestamp hwtstimeout initstepslew keyfile leapseclist leapsecmode
	leapsectz linux_freq_scale linux_hz local lock_all log logbanner logchange logdir mailonchange makestep manual maxchange maxclockerror maxdistance maxdrift maxjitter maxntsconnections maxsamples maxslewrate
	maxupdateskew minsamples minsources nocerttimecheck noclientlog nosystemcert ntpsigndsocket ntsaeads ntscachedir ntsdumpdir ntsntpserver ntsport ntsprocesses ntsratelimit ntsrefresh ntsrotate ntsservercert
	ntsserverkey ntstrustedcerts opencommands pidfile ptpdomain ptpport ratelimit refclock refresh reselectdist rtcautotrim rtcdevice rtcfile rtconutc rtcsync sched_priority smoothtime stratumweight tempcomp
	user`)

func wordSet(words string) map[string]bool {
	set := map[string]bool{}
	for _, w := range strings.Fields(words) {
		set[w] = true
	}
	return set
}

// chronyDay is the highest maxpoll with more than one question a day: 2^16 seconds are about 18 hours.
const chronyDay = 16

// sourceProblems says what SourceProblems has; all is false when there may be more lines than these.
func sourceProblems(sources []ChronySource, all bool) (problems []string) {
	if all && !slices.ContainsFunc(sources, func(s ChronySource) bool { return s.Kind == "server" && !s.NoSelect }) {
		problems = append(problems, "no line `server` names a time server to take the time from")
	}
	for _, s := range sources {
		switch at := "the line `" + s.Kind + "` (" + s.Source + ")"; {
		case s.Problem != "": // see chronyReader.unsure
		case s.MaxPoll < 0:
			problems = append(problems, at+" does not set maxpoll")
		case s.MaxPoll > chronyDay:
			problems = append(problems, at+" lets chronyd ask less than once a day: 2^"+strconv.FormatInt(s.MaxPoll, 10)+" seconds")
		}
	}
	return problems
}

// directories lists the files of directories that a line names, in the order in which chronyd reads them: of files with one name, that of the first directory counts.
func (r *chronyReader) directories(dirs []string, suffix, where string) (files []string, problem string) {
	seen := map[string]string{}
	for _, dir := range dirs {
		if path.IsAbs(dir) && !strings.Contains(dir, "..") { // after a link, .. is not what Clean makes of it
			dir = path.Clean(dir)
		}
		entries, err := r.fsys.ReadDir(dir)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return nil, where + ": a directory that it names cannot be read"
		}
		for _, e := range entries {
			if base := path.Base(e.Path); strings.HasSuffix(base, suffix) && base[0] != '.' && seen[base] == "" {
				seen[base] = e.Path
			}
		}
	}
	for _, base := range slices.Sorted(mapsKeys(seen)) {
		files = append(files, seen[base])
	}
	return files, ""
}

// sourceFile reads a file of a sourcedir, which has nothing but time servers. chronyd passes over a line that it does not take, and stops reading at one that is
// too long or does not end with a newline.
func (r *chronyReader) sourceFile(name string) (problem string) {
	r.files++
	data, err := r.fsys.ReadFile(name)
	switch {
	case hostfs.IsMissing(err): // a link to nothing, or a file that DHCP has taken back meanwhile
		return ""
	case err != nil:
		return name + " cannot be read"
	case r.files > chronyMaxFiles:
		return name + ": too many files with time servers"
	}
	n := 0
	for line := range strings.Lines(string(data)) {
		if n++; !strings.HasSuffix(line, "\n") || len(line) > chronyMaxLine {
			break
		}
		if words := chronyWords(line); len(words) > 0 {
			where := name + ":" + strconv.Itoa(n)
			s := r.source(words, where)
			if s.Problem == "" {
				continue
			}
			if len(r.sources) > 0 {
				r.sources = r.sources[:len(r.sources)-1]
			}
			if s.Problem != chronyNoOption {
				r.notSure("the line `" + s.Kind + "` (" + where + "): " + s.Problem)
			}
		}
	}
	return ""
}

// chronyWords splits a line, and returns nothing for a comment.
func chronyWords(line string) []string {
	words := strings.FieldsFunc(line, func(c rune) bool { return strings.ContainsRune(chronySpace, c) })
	if len(words) == 0 || strings.ContainsAny(words[0][:1], "!;#%") {
		return nil
	}
	return words
}

// chronyValue is what a value of an option looks like: a number in a range, or with a fraction, or a word of its own.
type chronyValue struct {
	min, max int64
	fraction bool
	words    []string
}

const chronyAny = 1<<31 - 1

// chronySourceOptions are the options of a time server that chronyd 4.8 knows, and the values that it takes for them; nil for one that stands alone.
var chronySourceOptions = map[string]*chronyValue{
	"auto_offline": nil, "burst": nil, "copy": nil, "iburst": nil, "ipv4": nil, "ipv6": nil, "noselect": nil, "nts": nil, "offline": nil, "prefer": nil, "require": nil, "trust": nil, "xleave": nil,
	"certset": {min: 0, max: chronyAny}, "filter": {min: 0, max: chronyAny}, "key": {min: 1, max: chronyAny}, "maxpoll": {min: -8, max: 32}, "maxsamples": {min: 0, max: chronyAny},
	"maxsources": {min: 1, max: chronyAny}, "maxunreach": {min: 0, max: chronyAny}, "minpoll": {min: -8, max: 32}, "minsamples": {min: 0, max: chronyAny}, "minstratum": {min: 0, max: 16},
	"ntsport": {min: 0, max: 65535}, "polltarget": {min: 1, max: chronyAny}, "port": {min: 0, max: 65535}, "presend": {min: -8, max: 32}, "version": {min: 1, max: 4},
	"asymmetry": {min: -chronyAny, max: chronyAny, fraction: true}, "maxdelay": {min: 0, max: chronyAny, fraction: true}, "maxdelaydevratio": {min: 0, max: chronyAny, fraction: true},
	"maxdelayquant": {min: 0, max: chronyAny, fraction: true}, "maxdelayratio": {min: 0, max: chronyAny, fraction: true}, "mindelay": {min: -chronyAny, max: chronyAny, fraction: true},
	"offset": {min: -chronyAny, max: chronyAny, fraction: true}, "extfield": {words: []string{"F323", "F324"}},
}

// takes reports whether a value is one that chronyd takes, and returns it when it has no fraction.
func (v *chronyValue) takes(value string) (n int64, ok bool) {
	if v.words != nil {
		return 0, slices.Contains(v.words, value)
	}
	if v.fraction {
		f, err := strconv.ParseFloat(value, 64)
		return 0, err == nil && chronyNumber.MatchString(value) && f >= float64(v.min) && f <= float64(v.max)
	}
	n, err := strconv.ParseInt(value, 10, 64)
	return n, err == nil && n >= v.min && n <= v.max
}

var (
	chronyHost   = regexp.MustCompile(`^[A-Za-z0-9:_.%-]{1,253}$`)
	chronyNumber = regexp.MustCompile(`^[+-]?\d{1,10}(\.\d{0,12})?$`)
)

const (
	chronyNoOption = "it has an option that chronyd does not know, so chronyd does not start"
	chronyOffline  = "it is offline, so chronyd asks the server only after a command of chronyc"
)

// source notes a line for a time server. chronyd does not start with a line that has an option or a value that it does not know, and nothing of such a line is shown.
func (r *chronyReader) source(words []string, where string) (s ChronySource) {
	s = ChronySource{Kind: strings.ToLower(words[0]), MaxPoll: -1, Source: where}
	if s.Kind != "server" && s.Kind != "pool" && s.Kind != "peer" { // a file of a sourcedir has nothing else
		return s
	}
	if r.tooMany = r.tooMany || len(r.sources) >= chronyMaxSources; r.tooMany {
		return s
	}
	defer func() { r.sources = append(r.sources, s) }()
	if len(words) < 2 || !chronyHost.MatchString(words[1]) {
		s.Problem = "it names no server"
		return s
	}
	minPoll, maxPoll, offline := int64(-1), int64(-1), false
	for i := 2; i < len(words); i++ {
		option := strings.ToLower(words[i])
		value, known := chronySourceOptions[option]
		if !known || value != nil && i+1 == len(words) {
			s.Problem = chronyNoOption
			return s
		}
		if value == nil {
			s.NoSelect = s.NoSelect || option == "noselect"
			offline = offline || option == "offline" || option == "auto_offline"
			continue
		}
		i++
		n, ok := value.takes(words[i])
		if !ok {
			s.Problem = "its " + option + " has a value that chronyd may not start with"
			return s
		}
		switch n = max(n, 0); option { // below 0 it asks more often than every second
		case "minpoll":
			minPoll = n
		case "maxpoll":
			maxPoll = n
		}
	}
	s.Name = words[1]
	if maxPoll >= 0 {
		s.MaxPoll = max(minPoll, maxPoll)
	}
	if offline {
		r.notSure("the line `" + s.Kind + "` (" + where + "): " + chronyOffline)
	}
	return s
}
