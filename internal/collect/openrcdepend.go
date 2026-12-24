package collect

import (
	"cmp"
	"maps"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/with-developer/vmsctl/internal/hostfs"
)

// This file finds the services that OpenRC starts because another one needs or
// wants them: "need" and "want" in depend() of its script, or rc_need and rc_want
// in its settings. "use", "after" and "before" only order those that start
// anyway. We compared it with OpenRC 0.62: what a boot starts, and what
// gendepends.sh prints for the scripts of all packages of Alpine 3.22.

// openrcRelations is what a service says of others.
type openrcRelations struct {
	// needs are the services that it needs or wants, provides the names that it
	// stands for. A word that is not known is notKnown.
	needs, provides []string
	// setting is the file with rc_need or rc_want, script the other one.
	setting, script string
	// fromSettings are the needs that are in setting.
	fromSettings []string
}

// openrcOutputs are what a command in depend() can print, by the SHA-256 sum of
// its text: those of nfs and nfsmount in all releases of Alpine from 3.18.
var openrcOutputs = map[string]string{
	"9877e938b1c6ba4654eecd2b6e0b52909b271c3363396d99df6022627c05862b": "rpc.svcgssd",
	"5d5212fe759ec0a0ccff12abac76d8b2c65cc3507168e96ce938969d0b00de53": "rpc.idmapd rpc.gssd",
}

// maxDependWork bounds the work on the relations of all services, in bytes read.
const maxDependWork = 32 << 20

// openrcPulled adds the services that the ones of the runlevels need or want,
// and that these need or want.
func (r *serviceReader) openrcPulled(services map[string]openrcService) {
	work := maxDependWork
	var providers, unread map[string][]string
	var problems []string
	unknown := func(name, why string) {
		if p := "which services " + name + " starts is not known: " + why; !slices.Contains(problems, p) {
			problems = append(problems, p)
		}
	}
	queue := slices.SortedFunc(maps.Keys(services), func(a, b string) int {
		return cmp.Or(cmp.Compare(services[a].rank, services[b].rank), strings.Compare(a, b))
	})
	for i := 0; i < len(queue); i++ {
		name := queue[i]
		s := services[name]
		of, problem := r.openrcRelations(name, s.script, &work)
		if problem != "" {
			unknown(name, problem)
		}
		if len(of.needs) > 0 && providers == nil {
			providers, unread = r.openrcProviders(&work)
		}
		for _, need := range of.needs {
			if strings.Contains(need, notKnown) {
				unknown(name, of.script)
				continue
			}
			target := need
			if by := providers[need]; len(by) > 0 {
				if slices.ContainsFunc(by, func(p string) bool {
					has, ok := services[p]
					return ok && (has.rank < s.rank || has.enabled && has.rank == s.rank)
				}) {
					continue
				}
				target = by[0] // OpenRC takes the first one when none is in the runlevel
			}
			if _, ok := services[target]; ok || target == name || !plainName(target) || strings.HasSuffix(target, ".sh") {
				continue
			}
			script := r.openrcScript(target)
			if script == "" { // OpenRC refuses to start one whose need is missing
				for _, by := range slices.Sorted(maps.Keys(unread)) {
					if services[by].script == "" {
						unknown(name, unread[by][0])
					}
				}
				continue
			}
			if text, err := r.fsys.ReadFile(script); err == nil && !openrcKnows(string(text)) {
				continue
			}
			source := of.script
			if slices.Contains(of.fromSettings, need) {
				source = of.setting
			}
			services[target] = openrcService{script: script, source: source, rank: s.rank}
			queue = append(queue, target)
		}
	}
	if len(problems) > 0 && r.openrcOthers(services) {
		r.unknownPrograms = append(r.unknownPrograms, problems...)
	}
}

// openrcOthers reports whether a service that is not one of these may start a
// server that a check wants off. When none does, it does not matter that a
// service may start others.
func (r *serviceReader) openrcOthers(services map[string]openrcService) bool {
	for name, script := range r.openrcAll() {
		if _, ok := services[name]; ok {
			continue
		}
		programs, problem := r.openrcPrograms(name, openrcService{script: script})
		if problem != "" || slices.ContainsFunc(programs, func(p string) bool { return unwantedServer.MatchString(path.Base(p)) }) {
			return true
		}
	}
	return false
}

// openrcAll returns the scripts of all services, by name.
func (r *serviceReader) openrcAll() map[string]string {
	all := map[string]string{}
	for _, dir := range openrcScriptDirs {
		for _, e := range r.readDir(dir) {
			if name := e.Name(); !strings.HasPrefix(name, ".") && r.openrcScript(name) == e.Path {
				all[name] = e.Path
			}
		}
	}
	return all
}

// openrcProviders returns the services that stand for a name, the first first,
// and those that may stand for any, with the reason.
func (r *serviceReader) openrcProviders(work *int) (providers, unread map[string][]string) {
	providers, unread = map[string][]string{}, map[string][]string{}
	all := r.openrcAll()
	names := slices.SortedFunc(maps.Keys(all), func(a, b string) int {
		dir := func(name string) int { return slices.Index(openrcScriptDirs, path.Dir(all[name])) }
		return cmp.Or(cmp.Compare(dir(a), dir(b)), strings.Compare(a, b))
	})
	for _, name := range names {
		of, problem := r.openrcRelations(name, all[name], work)
		if problem != "" {
			unread[name] = append(unread[name], problem)
		}
		for _, p := range of.provides {
			if strings.Contains(p, notKnown) {
				unread[name] = append(unread[name], all[name])
			} else {
				providers[p] = append(providers[p], name)
			}
		}
	}
	return providers, unread
}

var (
	openrcShebang = regexp.MustCompile(`^#!?\s*\S*/(openrc-run|runscript)(\s|$)`)
	// rcNeeds is a setting with the services that others need.
	rcNeeds = regexp.MustCompile(`(?mi)^[^#\n]*\brc_\w*(need|want)=`)
	notWord = regexp.MustCompile(`\W`)
	// lsbHeader is a line of the header of the scripts of Debian, whose OpenRC reads it.
	lsbHeader = regexp.MustCompile(`(?mi)^#\s*(Provides|Required-Start):[ \t]*(.*)$`)
)

// openrcKnows reports whether OpenRC starts a script for another service: it has
// to be one of its own, or in Debian one with the header of LSB.
func openrcKnows(text string) bool {
	return openrcShebang.MatchString(text) || strings.Contains(text, "### BEGIN INIT INFO")
}

// openrcRelations reads what a service says of others. problem says why that is
// not known; it never has text of a file, which can be a secret.
func (r *serviceReader) openrcRelations(name, script string, work *int) (of openrcRelations, problem string) {
	of.script = script
	text, err := r.fsys.ReadFile(script)
	switch {
	case hostfs.IsMissing(err):
		return of, ""
	case err != nil:
		return of, err.Error()
	case len(text) > maxScript:
		return of, script + " is too long"
	case !openrcShebang.Match(text):
		for _, m := range lsbHeader.FindAllStringSubmatch(string(text), -1) {
			for _, w := range strings.Fields(m[2]) {
				switch {
				case strings.HasPrefix(w, "$"), w == name: // what $network stands for only orders
				case strings.EqualFold(m[1], "Provides"):
					of.provides = append(of.provides, w)
				default:
					of.needs = append(of.needs, w)
				}
			}
		}
		return of, ""
	}
	// OpenRC reads the files that openrc-run does, in another order.
	files := slices.Concat(rcServiceFiles(name, script), r.rcConfFiles())
	texts := make([]string, 0, len(files)+1)
	relevant := func(text []byte) bool {
		return slices.ContainsFunc([]string{"need", "want", "provide"}, func(w string) bool { return strings.Contains(strings.ToLower(string(text)), w) })
	}
	says := relevant(text)
	for _, file := range files {
		data, err := r.fsys.ReadFile(file)
		switch {
		case hostfs.IsMissing(err):
		case err != nil:
			problem = err.Error()
		case len(data) > maxScript:
			problem = file + " is too long"
		default:
			says = says || relevant(data)
			texts = append(texts, string(data))
			if *work -= len(data); rcNeeds.Match(data) {
				of.setting = file
			}
		}
	}
	if *work -= len(text); *work < 0 {
		return of, "it takes too long to read"
	}
	if !says {
		return of, problem
	}

	d := &openrcReader{service: name, relations: &of}
	// depend() is called when the script has set all its variables, also those
	// that it sets further down. So they are read first.
	set := r.openrcReader(script, map[string]string{"SVCNAME": name, "RC_SVCNAME": name, "RC_SERVICE": script, "RC_UNAME": "Linux"}, nil)
	set.depends = func([]string, bool) {}
	for _, t := range append(texts, string(text)) {
		set.shell(t, []string{script}, 0)
		for line := range strings.Lines(t) {
			if m := rcDefault.FindStringSubmatch(strings.TrimSpace(line)); m != nil && set.value("${"+m[1]+"}") == "" {
				set.set(m[1], set.value(m[2]))
			}
		}
	}
	reader := r.openrcReader(script, set.vars, set)
	reader.depends = d.command
	reader.shell(string(text), []string{script}, 0)
	*work -= 2*maxCommandWork - set.work - reader.work
	if set.work < 0 || reader.work < 0 {
		return of, "it takes too long to read " + script
	}
	for _, relation := range []string{"need", "want", "provide"} {
		id := notWord.ReplaceAllString(name, "_") + "_"
		upper := strings.ToUpper(relation)
		for _, variable := range []string{"rc_" + id + relation, "rc_" + relation, "RC_" + id + upper, "RC_" + upper} {
			v := set.vars[variable]
			if set.lost[variable] {
				v = notKnown
			}
			if v != "" {
				d.settings = true
				d.command([]string{relation, v}, false)
				d.settings = false
				break
			}
		}
	}
	return of, problem
}

// openrcReader returns a reader of a script, with the variables that are set
// before it. after is the reader that read them, if any.
func (r *serviceReader) openrcReader(script string, vars map[string]string, after *commandReader) *commandReader {
	c := &commandReader{units: r.unitFiles, vars: map[string]string{}, lost: map[string]bool{}, dir: path.Dir(script), work: maxCommandWork}
	c.env = func(name string) (string, varState) {
		if v, ok := vars[name]; ok {
			return v, varSet
		}
		if after != nil && after.lost[name] {
			return "", varUnknown
		}
		return "", varUnset
	}
	c.sourced = after != nil && after.sourced
	return c
}

// openrcReader gets the commands of a script: need, want and provide.
type openrcReader struct {
	service   string
	relations *openrcRelations
	settings  bool // they are those of rc_need, rc_want and rc_provide
}

func (d *openrcReader) command(words []string, branch bool) {
	list := &d.relations.needs
	switch words[0] {
	case "need", "want":
	case "provide":
		list = &d.relations.provides
	default:
		return
	}
	for _, w := range strings.Fields(strings.Join(words[1:], " ")) {
		switch {
		case strings.HasPrefix(w, "!"):
			if !branch { // rc_need="!net" takes back what the script says
				*list = slices.DeleteFunc(*list, func(o string) bool { return o == w[1:] })
			}
		case w != d.service && !slices.Contains(*list, w):
			*list = append(*list, w)
			if d.settings {
				d.relations.fromSettings = append(d.relations.fromSettings, w)
			}
		}
	}
}
