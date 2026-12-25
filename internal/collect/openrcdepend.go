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
	// from is the file with the setting that has a need, for those that are not
	// in the script.
	from map[string]string
}

// openrcOutputs are what a command in depend() can print, by the SHA-256 sum of
// its text: those of nfs and nfsmount in all releases of Alpine from 3.18.
var openrcOutputs = map[string]string{
	"9877e938b1c6ba4654eecd2b6e0b52909b271c3363396d99df6022627c05862b": "rpc.svcgssd",
	"5d5212fe759ec0a0ccff12abac76d8b2c65cc3507168e96ce938969d0b00de53": "rpc.idmapd rpc.gssd",
}

// maxDependWork bounds the work on the relations of all services, in bytes read.
// The 775 scripts of Alpine 3.22 take 24 MB together.
const maxDependWork = 16 << 20

// maxRelationsWork bounds each reading of one script for its relations, so that one takes a part of maxDependWork only.
const maxRelationsWork = 2 << 20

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
	for i := 0; i < len(queue) && work >= 0; i++ {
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
				unknown(name, s.script)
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
			services[target] = openrcService{script: script, source: cmp.Or(of.from[need], s.script), rank: s.rank}
			queue = append(queue, target)
		}
	}
	if work < 0 {
		problems = append(problems, "which services the ones of the runlevels start is not known: it takes too long to read")
	}
	if len(problems) > 0 && (work < 0 || r.openrcOthers(services)) {
		r.unknownPrograms = append(r.unknownPrograms, problems...)
	}
}

// reviewedServer matches the servers of which a check says that there are none
// (the "applies" of rules/services), besides those that it wants off.
var reviewedServer = regexp.MustCompile(`^((in\.)?ftpd|vsftpd|proftpd|pure-ftpd|named|pdns_server|knotd|nsd|sendmail|exim4?|master|postfix|smtpd|smbd|samba|(open)?ntpd|chronyd)$`)

// openrcOthers reports whether a service that is not one of these may start a
// server that a check asks for. When none does, it does not matter that a
// service may start others.
func (r *serviceReader) openrcOthers(services map[string]openrcService) bool {
	for name, script := range r.openrcAll() {
		if _, ok := services[name]; ok {
			continue
		}
		programs, problem := r.openrcPrograms(name, openrcService{script: script})
		if problem != "" || slices.ContainsFunc(programs, func(p string) bool {
			return unwantedServer.MatchString(path.Base(p)) || reviewedServer.MatchString(path.Base(p))
		}) {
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
	dependsOn     = regexp.MustCompile(`\bdepend[ \t]*\(\)\s*\{`)
	notWord       = regexp.MustCompile(`\W`)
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
	type settings struct{ file, text string }
	var files []settings
	*work -= len(text)
	for _, file := range slices.Concat(rcServiceFiles(name, script), r.rcConfFiles()) {
		data, err := r.fsys.ReadFile(file)
		switch {
		case hostfs.IsMissing(err):
		case err != nil:
			problem = err.Error()
		case len(data) > maxScript:
			problem = file + " is too long"
		default:
			files = append(files, settings{file, string(data)})
			*work -= len(data)
		}
	}
	if *work < 0 {
		return of, "it takes too long to read"
	}

	// depend() is called when the script has set all its variables, also those
	// that it sets further down. So they are read first.
	set := r.openrcReader(script, map[string]string{"SVCNAME": name, "RC_SVCNAME": name, "RC_SERVICE": script, "RC_UNAME": "Linux"}, nil)
	set.depends = func([]string, bool) {}
	defaults := func(text string) {
		for line := range strings.Lines(text) {
			if m := rcDefault.FindStringSubmatch(strings.TrimSpace(line)); m != nil && set.value("${"+m[1]+"}") == "" {
				set.set(m[1], set.value(m[2]))
			}
		}
	}
	value := func(variable string) string {
		if set.lost[variable] {
			return notKnown
		}
		return set.vars[variable]
	}
	own := openrcVariables(name)
	from, before := map[string]string{}, map[string]string{} // the settings have them
	for _, s := range files {
		set.shell(s.text, []string{script}, 0)
		defaults(s.text)
		for _, variable := range slices.Concat(own["need"], own["want"], own["provide"]) {
			if v := value(variable); v != before[variable] {
				before[variable], from[variable] = v, s.file
			}
		}
	}
	set.every = true
	set.shell(string(text), []string{script}, 0)
	defaults(string(text))

	said := map[string][]string{} // by relation
	add := func(relation, list, file string) {
		for _, w := range strings.Fields(list) {
			if w == name || strings.HasPrefix(w, "!") || slices.Contains(said[relation], w) {
				continue
			}
			if file != "" && !slices.Contains(said["need"], w) && !slices.Contains(said["want"], w) {
				of.from[w] = file
			}
			said[relation] = append(said[relation], w)
		}
	}
	reader := r.openrcReader(script, set.vars, set)
	reader.every = true
	reader.depends = func(words []string, _ bool) {
		if own[words[0]] != nil {
			add(words[0], strings.Join(words[1:], " "), "")
		}
	}
	reader.shell(string(text), []string{script}, 0)
	*work -= 2*maxRelationsWork - set.work - reader.work
	// A command of depend() that is not known can be need.
	if at := dependsOn.FindIndex(text); at != nil {
		body := string(text[at[1]-1:])
		if end := closing(body, '{', '}'); end >= 0 {
			body = body[1:end]
		}
		commands := r.openrcReader(script, set.vars, set)
		commands.depends = func(words []string, _ bool) {
			if strings.Contains(words[0], notKnown) {
				add("need", notKnown, "")
			}
		}
		if strings.ContainsAny(body, "$`") {
			commands.shell(body, []string{script}, 0)
			*work -= maxRelationsWork - commands.work
		}
	}
	switch {
	case set.work < 0 || reader.work < 0:
		return of, "it takes too long to read " + script
	case set.unknown || reader.unknown || (set.unread || reader.unread) && !dependsOn.Match(text):
		problem = script
	}
	of.from = map[string]string{}
	for _, relation := range []string{"need", "want", "provide"} {
		for _, variable := range own[relation] {
			v := value(variable)
			if v == "" {
				continue
			}
			if v == before[variable] { // rc_need="!net" takes back what the script says
				for _, w := range strings.Fields(v) {
					if w[0] == '!' {
						said[relation] = slices.DeleteFunc(said[relation], func(o string) bool { return o == w[1:] })
					}
				}
			}
			add(relation, v, cmp.Or(from[variable], script))
			break
		}
	}
	of.needs, of.provides = said["need"], said["provide"]
	for _, w := range said["want"] {
		if !slices.Contains(of.needs, w) {
			of.needs = append(of.needs, w)
		}
	}
	return of, problem
}

// openrcVariables are the settings with what a service says of others, by
// relation. The first that is set counts.
func openrcVariables(service string) map[string][]string {
	all := map[string][]string{}
	id := notWord.ReplaceAllString(service, "_") + "_"
	for _, relation := range []string{"need", "want", "provide"} {
		upper := strings.ToUpper(relation)
		all[relation] = []string{"rc_" + id + relation, "rc_" + relation, "RC_" + id + upper, "RC_" + upper}
	}
	return all
}

// openrcReader returns a reader of a script, with the variables that are set
// before it. after is the reader that read them, if any.
func (r *serviceReader) openrcReader(script string, vars map[string]string, after *commandReader) *commandReader {
	c := &commandReader{units: r.unitFiles, vars: map[string]string{}, lost: map[string]bool{}, dir: path.Dir(script), work: maxRelationsWork}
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

// sourceDepends follows a file that a script of OpenRC reads. OpenRC reads no
// missing one either.
func (r *commandReader) sourceDepends(file string, depth int) {
	if slices.Contains(r.reading, file) {
		return
	}
	r.reading = append(r.reading, file)
	defer func(unknown bool) {
		r.reading, r.unknown = r.reading[:len(r.reading)-1], r.unknown || unknown
	}(r.unknown)
	r.unknown = false
	if text, ok, _ := r.scriptText(file, true); ok {
		r.shell(text, r.params, depth+1)
	} else if r.work >= 0 && (r.unknown || strings.ContainsFunc(file, isBlank)) { // a name with a blank can be several
		r.unknown, r.unread, r.sourced = false, true, true
	}
}
