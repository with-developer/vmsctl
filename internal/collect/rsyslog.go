package collect

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"reflect"
	"regexp"
	"slices"
	"strings"

	"github.com/with-developer/vmsctl/internal/engine"
	"github.com/with-developer/vmsctl/internal/hostfs"
)

// Rsyslog is the `rsyslog` facts: the logging rules of /etc/rsyslog.conf and
// the files it includes.
type Rsyslog struct {
	// Present is false when there is no /etc/rsyslog.conf.
	Present bool `json:"present"`
	// Rules are the selector rules (auth,authpriv.* /var/log/auth.log).
	Rules []RsyslogRule `json:"rules"`
	// NetworkInputs are the lines, outside of comments, that name an input for messages of other hosts, in the old syntax or in RainerScript.
	NetworkInputs []RsyslogInput `json:"network_inputs"`
}

// RsyslogInput is a line that lets rsyslog receive messages over the network.
type RsyslogInput struct {
	// Name is the input module (imtcp), or the directive that opens a port ($UDPServerRun), in small letters.
	Name  string `json:"name"`
	Where string `json:"where"`
}

// RsyslogRule is one selector rule and where it sends the messages.
type RsyslogRule struct {
	Selector string `json:"selector"`
	// Target is a file, "@host" for a remote server, a legacy module action
	// (":omusrmsg:", ":ommysql:": its arguments are dropped, they can hold a
	// password), or the module of a RainerScript action.
	Target string `json:"target"`
	Where  string `json:"where"`
}

const (
	rsyslogConf     = "/etc/rsyslog.conf"
	rsyslogMaxFiles = 100
	rsyslogMaxJoins = 1000 // lines of a file that a backslash joins to the next one
)

var (
	// A selector is facility.priority pairs joined by ; with , between facilities.
	rsyslogRule   = regexp.MustCompile(`^([*A-Za-z0-9_,;.!=-]+\.[*A-Za-z0-9_!=-]+(?:;[*A-Za-z0-9_,.!=-]+)*)\s+(\S.*)$`)
	rsyslogAction = regexp.MustCompile(`action\s*\(([^)]*)\)`)
	rsyslogFile   = regexp.MustCompile(`file\s*=\s*"([^"]*)"`)
	rsyslogType   = regexp.MustCompile(`type\s*=\s*"([^"]*)"`)
	rsyslogInc    = regexp.MustCompile(`(?i)^include\s*\([^)]*?\bfile\s*=\s*"([^"\\]*)"`) // no escape, as in "/etc/x\056conf"
	// The modules that listen, and the directives of the old syntax that open a port. An underscore or letter before or after makes it another name.
	rsyslogInput = regexp.MustCompile(`(?i)\b(im(?:tcp|udp|relp|ptcp|gssapi|dtls|http|czmq|zmq3|3195))\b|(\$[a-z0-9]*serverrun)\b`)
	// An include that is not a whole statement in one line, and a module whose name comes from the environment (in backticks), has an escape or is in the next line.
	rsyslogAnyInc = regexp.MustCompile(`(?i)(^|[^a-z0-9_.])(include\s*(\(|$)|\$includeconfig|(load|type)\s*=\s*(` + "`" + `|"[^"]*\\|$))`)
)

type rsyslogCollector struct{}

func (rsyslogCollector) Name() string          { return "rsyslog" }
func (rsyslogCollector) Version() int          { return 2 }
func (rsyslogCollector) Access() engine.Access { return engine.AccessFilesystem }
func (rsyslogCollector) Type() reflect.Type    { return reflect.TypeFor[Rsyslog]() }

func (rsyslogCollector) Collect(ctx context.Context, h *hostfs.Host) (engine.Facts, error) {
	r := &Rsyslog{Rules: []RsyslogRule{}, NetworkInputs: []RsyslogInput{}}
	p := &rsyslogParser{fsys: h.FS, out: r, seen: map[string]bool{}}
	if err := p.file(rsyslogConf, 0); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			f := engine.Facts{Value: r, Complete: true}
			if _, p.inputProblems = rsyslogCommand(ctx, h); len(p.inputProblems) > 0 {
				f.Unknown, f.Skipped = []string{"present"}, p.inputProblems
			}
			return f, nil
		}
		if errors.Is(err, fs.ErrPermission) {
			return engine.Facts{}, errors.New("rsyslog.conf cannot be read (run vmsctl as root)")
		}
		return engine.Facts{}, err
	}
	r.Present = true
	f := engine.Facts{Value: r, Complete: len(p.skipped) == 0, Skipped: p.skipped}
	_, problems := rsyslogCommand(ctx, h)
	p.inputProblems = append(p.inputProblems, problems...)
	if len(p.inputProblems) > 0 {
		f.Partial, f.Skipped = []string{"network_inputs"}, append(f.Skipped, p.inputProblems...)
	}
	return f, nil
}

type rsyslogParser struct {
	fsys    hostfs.FS
	out     *Rsyslog
	seen    map[string]bool
	skipped []string
	// inputProblems are why there may be more NetworkInputs. The rules do not depend on them.
	inputProblems []string
}

// rsyslogCommand looks for another configuration file in the command line of rsyslogd. units is nil for an image, where nothing starts it.
func rsyslogCommand(ctx context.Context, h *hostfs.Host) (units *serviceReader, problems []string) {
	if h.Image {
		return nil, nil
	}
	units = newServiceReader(ctx, h)
	units.units()
	if problem := units.unitFiles.ownDaemonConfig("rsyslog.service", "rsyslogd", rsyslogConf, "46AdnqQwx", "iu"); problem != "" {
		problems = append(problems, problem)
	}
	return units, append(problems, units.skipped...)
}

// rsyslogUnit looks for what else in the unit of rsyslogd keeps it from doing what its configuration says. families are 4 or 6 when it uses only that version of IP.
func rsyslogUnit(units *serviceReader) (families string, problems []string) {
	if units == nil {
		return "", nil
	}
	const unit = "rsyslog.service"
	u := units.unitFiles
	s := u.load(unit)
	for _, key := range slices.Sorted(maps.Keys(s.confined)) {
		problems = append(problems, unit+" may keep rsyslogd from writing files or from the network ("+s.confined[key]+")")
	}
	if s.hides != "" {
		problems = append(problems, unit+" gives rsyslogd other files than those of the host ("+s.hides+")")
	}
	if v, state := u.variable(s, unit, "RSYSLOG_MODDIR"); state != varUnset && len(s.exec) > 0 {
		problems = append(problems, unit+" may give rsyslogd other modules ("+cmp.Or(v.source, unit)+")")
	}
	for _, family := range []string{"4", "6"} {
		// The other option is one that vmsctl does not follow then.
		if u.ownDaemonConfig(unit, "rsyslogd", rsyslogConf, strings.Replace("46AdnqQwx", family, "", 1), "iu") != "" {
			families += family
		}
	}
	return families, problems
}

func (p *rsyslogParser) inputProblem(where, problem string) {
	if len(p.inputProblems) < 5 {
		p.inputProblems = append(p.inputProblems, where+": "+problem)
	}
}

func (p *rsyslogParser) file(name string, depth int) error {
	switch {
	case p.seen[name]:
		return nil
	case depth > 8:
		p.skipped = append(p.skipped, name+": included too deeply")
		return nil
	case len(p.seen) >= rsyslogMaxFiles:
		if !slices.Contains(p.skipped, "too many included files") {
			p.skipped = append(p.skipped, "too many included files")
		}
		return nil
	}
	p.seen[name] = true
	data, err := p.fsys.ReadFile(name)
	if err != nil {
		return err
	}
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	line, joins, begun, where := 0, 0, "", ""
	block := false  // a /* before this line, also one in a file name of the old syntax
	quotes := false // a string that goes on after its line, so that quotes no longer say what is in a string
	for sc.Scan() {
		line++
		if begun == "" {
			where = fmt.Sprintf("%s:%d", name, line)
		}
		text := begun + strings.TrimSpace(sc.Text())
		code, opens, unclosed := withoutRsyslogComment(text)
		begun = ""
		quotes = quotes || unclosed
		block = block || opens && !isRsyslogIncludeConfig(code) || quotes && strings.Contains(code, "/*")
		if block && strings.Contains(text[len(code):], "*/") {
			p.inputProblem(where, "a comment that may end before the end of its line")
		}
		if code == "" {
			continue
		}
		if code == text && strings.HasSuffix(sc.Text(), `\`) {
			if joins++; joins <= rsyslogMaxJoins {
				begun = strings.TrimSuffix(text, `\`)
				continue
			}
			p.inputProblem(where, "too many lines that go on in the next one")
		}
		p.inputs(code, where)
		switch {
		case strings.HasPrefix(strings.ToLower(code), "$includeconfig"):
			if strings.HasPrefix(text[len(code):], "#") { // rsyslog has it in the name
				p.inputProblem(where, "an include or a module that vmsctl does not follow")
				continue
			}
			p.include(code[len("$includeconfig"):], depth)
		case rsyslogInc.MatchString(code):
			p.include(rsyslogInc.FindStringSubmatch(code)[1], depth)
		case strings.HasPrefix(text, "$"):
			// a legacy directive
		default:
			// Anything that is not a selector rule (module(), global(), a continuation line)
			// does not match.
			if m := rsyslogRule.FindStringSubmatch(text); m != nil {
				p.out.Rules = append(p.out.Rules, RsyslogRule{Selector: m[1], Target: rsyslogTarget(m[2]), Where: where})
			}
		}
	}
	if begun != "" {
		p.inputProblem(where, "a line that goes on after the end of the file")
	}
	if err := sc.Err(); err != nil {
		p.skipped = append(p.skipped, fmt.Sprintf("%s:%d: the rest of the file was not read (%v)", name, line+1, err))
	}
	return nil
}

// isRsyslogIncludeConfig says whether a line is an include of the old syntax with one name and nothing after it.
func isRsyslogIncludeConfig(code string) bool {
	return strings.HasPrefix(strings.ToLower(code), "$includeconfig") && len(strings.Fields(code)) == 2
}

// withoutRsyslogComment cuts a line at a # that is not in a string. It also says whether a /* is before that and in no string, and whether a string does not end in the line.
func withoutRsyslogComment(text string) (code string, opens, unclosed bool) {
	quote := byte(0)
	for i := 0; i < len(text); i++ {
		switch c := text[i]; {
		case c == quote:
			quote = 0
		case c == '\\' && quote != 0:
			i++
		case quote == 0 && (c == '"' || c == '\'' || c == '`'):
			quote = c
		case quote == 0 && c == '#':
			return strings.TrimRight(text[:i], " \t"), opens, false
		case quote == 0 && strings.HasPrefix(text[i:], "/*"):
			opens = true
		}
	}
	return text, opens, quote != 0
}

// inputs looks for inputs of the network in a line, wherever in a statement they are, and for an include that file does not follow.
func (p *rsyslogParser) inputs(text, where string) {
	for _, m := range rsyslogInput.FindAllStringSubmatch(text, -1) {
		p.out.NetworkInputs = append(p.out.NetworkInputs, RsyslogInput{Name: strings.ToLower(m[1] + m[2]), Where: where})
	}
	followed := rsyslogInc.MatchString(text) || isRsyslogIncludeConfig(text)
	if n := len(rsyslogAnyInc.FindAllString(text, -1)); n > 0 && !followed || n > 1 {
		p.inputProblem(where, "an include or a module that vmsctl does not follow")
	}
}

// include reads the files a glob or path names; a path that matches nothing is
// fine (rsyslog's include is optional for a glob).
func (p *rsyslogParser) include(pattern string, depth int) {
	pattern = strings.Trim(strings.TrimSpace(pattern), `"`)
	if pattern == "" {
		return
	}
	files, problems, err := rsyslogIncluded(p.fsys, pattern, 0)
	if err != nil {
		p.skipped = append(p.skipped, err.Error())
		return
	}
	p.skipped = append(p.skipped, problems...)
	for _, f := range files {
		if err := p.file(f, depth+1); err != nil && !errors.Is(err, fs.ErrNotExist) {
			p.skipped = append(p.skipped, fmt.Sprintf("%s: %v", f, err))
		}
	}
}

// rsyslogTarget says where a rule's action sends messages.
func rsyslogTarget(action string) string {
	action = strings.TrimSpace(action)
	if m := rsyslogAction.FindStringSubmatch(action); m != nil {
		if f := rsyslogFile.FindStringSubmatch(m[1]); f != nil {
			return f[1]
		}
		if t := rsyslogType.FindStringSubmatch(m[1]); t != nil {
			return "action " + t[1]
		}
		return "action"
	}
	// A legacy module action carries its arguments after the module name
	// (:ommysql:host,database,user,password, or >host,database,user,password for
	// MySQL): only the module is kept.
	if strings.HasPrefix(action, ">") {
		return ">" // the legacy MySQL action
	}
	if strings.HasPrefix(action, ":") {
		if end := strings.Index(action[1:], ":"); end >= 0 {
			return action[:end+2]
		}
		return action
	}
	if i := strings.IndexAny(action, " \t;"); i > 0 {
		action = action[:i]
	}
	return strings.TrimPrefix(action, "-") // "-" means no sync after each write
}
