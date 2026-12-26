package collect

import (
	"cmp"
	"slices"
	"strconv"
	"strings"

	"github.com/with-developer/vmsctl/internal/facts"
)

// This file tells which system calls the loaded rules record, for the uses that the STIG asks about: a rule counts when its filters let
// every event of that use through. The kernel takes the rules of the exit list in their order (see auditnever.go), so a never rule before
// it that may match some of the events leaves the answer unknown, and one that matches all of them makes it a no.

// auditRange are the values that a field of an event can have.
type auditRange struct{ lo, hi uint32 }

// auditUse is one kind of event, as the filters of a line of the STIG say it.
type auditUse struct {
	who   string
	known map[string]auditRange // what is known of the event, by the name of the filter
	// differ are the two user or group IDs that are not the same, and subject is the type of SELinux.
	differ, subject string
	// needs are the fields that a rule has to have a filter for. The STIG calls it a finding when no line has them, also where a wider rule
	// records the same events. The operator and the value may be others than the STIG's: records tells whether all of the events pass.
	needs []string
}

var (
	auditLoggedIn = auditRange{auditMinUser, 1<<32 - 2}
	auditRoot     = auditRange{0, 0}

	// auditUses are the uses that a control names, each with all that has to be recorded.
	auditUses = map[string][]auditUse{
		"users": {{who: "users who logged in", known: map[string]auditRange{"auid": auditLoggedIn}}},
		"users-and-root": {
			{who: "users who logged in", known: map[string]auditRange{"auid": auditLoggedIn}},
			{who: "root (auid=0)", known: map[string]auditRange{"auid": auditRoot}},
		},
		"denied": {
			{who: "users who logged in and get EPERM", known: map[string]auditRange{"auid": auditLoggedIn, "exit": {1<<32 - 1, 1<<32 - 1}, "success": {0, 0}}, needs: []string{"exit"}},
			{who: "users who logged in and get EACCES", known: map[string]auditRange{"auid": auditLoggedIn, "exit": {1<<32 - 13, 1<<32 - 13}, "success": {0, 0}}, needs: []string{"exit"}},
		},
		"elevated": {
			{who: "programs that get the user ID of root (uid!=euid, euid=0)", known: map[string]auditRange{"euid": auditRoot}, differ: "euid uid", needs: []string{"compare", "euid"}},
			{who: "programs that get the group ID of root (gid!=egid, egid=0)", known: map[string]auditRange{"egid": auditRoot}, differ: "egid gid", needs: []string{"compare", "egid"}},
		},
		"cron": {
			{who: "cron as root (subj_type=crond_t, euid=0)", known: map[string]auditRange{"euid": auditRoot}, subject: "crond_t", needs: []string{"subj_type"}},
			{who: "cron for users who logged in (subj_type=crond_t)", known: map[string]auditRange{"auid": auditLoggedIn}, subject: "crond_t", needs: []string{"subj_type"}},
		},
	}

	// auditCalls are the groups of system calls that the facts have an answer for, by the key in Audit.Calls.
	auditCalls = map[string]auditCallGroup{
		"chmod":         {"users", []string{"chmod", "fchmod", "fchmodat"}},
		"chown":         {"users", []string{"chown", "fchown", "fchownat", "lchown"}},
		"xattr":         {"users-and-root", []string{"setxattr", "fsetxattr", "lsetxattr", "removexattr", "fremovexattr", "lremovexattr"}},
		"delete":        {"users", []string{"rename", "unlink", "rmdir", "renameat", "unlinkat"}},
		"denied-access": {"denied", []string{"truncate", "ftruncate", "creat", "open", "openat", "open_by_handle_at"}},
		"module-remove": {"users", []string{"delete_module"}},
		"module-load":   {"users", []string{"init_module", "finit_module"}},
		"umount":        {"users", []string{"umount"}},
		"umount2":       {"users", []string{"umount2"}},
		"elevated":      {"elevated", []string{"execve"}},
		"cron":          {"cron", []string{"execve"}},
	}
)

// auditCallGroup are system calls and the use of them that is asked for.
type auditCallGroup struct {
	use   string
	calls []string
}

// auditShare is how much of a kind of event a filter or a rule matches.
type auditShare int

const (
	auditNone auditShare = iota
	auditSome            // or it is not known
	auditAll
)

func auditWhole(all bool) auditShare {
	if all {
		return auditAll
	}
	return auditNone
}

// share is how many of the events of u pass a filter. The architecture is left to onArch.
func (h *auditHost) share(u *auditUse, f auditField) auditShare {
	same := f.op == "="
	switch f.name {
	case "key", "arch":
		return auditAll
	case "compare":
		if f.value == u.differ {
			return auditWhole(!same)
		}
		return auditSome
	case "subj_type":
		if u.subject == "" {
			return auditSome
		}
		return auditWhole(same == (f.value == u.subject))
	case "loginuid":
		f.name = "auid"
	}
	r, known := u.known[f.name]
	if !known {
		return auditSome
	}
	v, ok := h.number(f)
	if !ok {
		if f.name == "exit" && (same || f.op == "!=") { // the name of another error
			return auditWhole(!same)
		}
		return auditSome
	}
	if f.name == "success" { // the kernel looks at whether it is zero, and has numbers of its own for the two (1 and 2) that < and > compare
		if !same && f.op != "!=" {
			return auditSome
		}
		v = min(v, 1)
	}
	switch f.op {
	case "=", "!=":
		switch {
		case r.lo == v && r.hi == v:
			return auditWhole(same)
		case r.lo <= v && v <= r.hi:
			return auditSome
		}
		return auditWhole(!same)
	case "<":
		return auditPart(r.lo < v, r.hi < v)
	case "<=":
		return auditPart(r.lo <= v, r.hi <= v)
	case ">":
		return auditPart(r.hi > v, r.lo > v)
	case ">=":
		return auditPart(r.hi >= v, r.lo >= v)
	}
	return auditSome
}

func auditPart(some, all bool) auditShare {
	switch {
	case all:
		return auditAll
	case some:
		return auditSome
	}
	return auditNone
}

// number is the value of a filter as the kernel gets it; false for a name that is not known.
func (h *auditHost) number(f auditField) (uint32, bool) {
	value := f.value
	switch f.name {
	case "exit":
		name, negative := strings.CutPrefix(value, "-")
		if n := map[string]uint32{"EPERM": 1, "EACCES": 13}[name]; n != 0 && negative {
			return -n, true
		} else if n != 0 {
			return n, true
		}
	case "euid", "auid":
		value = cmp.Or(h.users[value], value)
	case "egid":
		value = cmp.Or(h.groups[value], value)
	}
	text, form := auditNumber(value)
	n, err := strconv.ParseUint(text, 10, 32)
	return uint32(n), form == '1' && err == nil
}

// onArch is how many of the calls of the programs of an architecture (b64 or b32) pass the arch= of a rule.
func (r *auditRule) onArch(arch string) auditShare {
	for _, f := range r.sent {
		switch {
		case f.name != "arch":
		case f.value != "b64" && f.value != "b32" && r.unsure != "":
			return auditSome
		case (f.value == arch) != (f.op == "="):
			return auditNone
		}
	}
	return auditAll
}

// onCall is whether a rule is for a system call of an architecture. A rule has the numbers of its calls: without arch= those of 64-bit
// programs, which are other calls for 32-bit ones, and with arch!= those of the machine that it names, which is not the one that it is for.
func (r *auditRule) onCall(arch, call string) auditShare {
	switch {
	case len(r.calls) == 0, slices.Contains(r.calls, "all"):
		return auditAll
	case cmp.Or(r.arch, "b64") != arch:
		return auditSome
	case slices.Contains(r.calls, call):
		return auditAll
	case slices.ContainsFunc(r.calls, func(c string) bool { return c != "" && isDigit(c[0]) }):
		return auditSome
	}
	return auditNone
}

// records is how many of the events of one use of a call a rule matches.
func (h *auditHost) records(r *auditRule, u *auditUse, arch, call string) auditShare {
	if r.perms != "" && (call == "execve") != strings.Contains(r.perms, "x") && (r.perms == "x" || call == "execve") {
		return auditNone // perm=x is about running programs only
	}
	share := min(r.onArch(arch), r.onCall(arch, call))
	for _, f := range r.sent {
		share = min(share, h.share(u, f))
	}
	return share
}

// events are the kinds of events of a use, to compare it with the exclude rules.
func (u *auditUse) events(arch, call string) auditEvents {
	events := auditB64
	if arch == "b32" {
		events = auditB32
	}
	switch u.known["auid"] {
	case auditLoggedIn:
		events &= auditUsers
	case auditRoot:
		if _, known := u.known["auid"]; known {
			events &= auditOthers
		}
	}
	if call == "execve" {
		return events & auditOnRun
	}
	return events & auditOnFile
}

// exit keeps a rule of the exit list in the order in which the kernel looks at them.
func (st *auditState) exit(r auditRule) {
	if r.first {
		st.exits = slices.Insert(st.exits, 0, r)
	} else {
		st.exits = append(st.exits, r)
	}
}

// recorded tells whether every event of one use of a call is recorded: source is the rule that does it, no says why it is not, and
// unknown why that cannot be told. One of them is set.
func (st *auditState) recorded(h *auditHost, u *auditUse, arch, call string) (source, no, unknown string) {
	perhaps, spared := "", ""
	for i := range st.exits {
		r := &st.exits[i]
		share := h.records(r, u, arch, call)
		switch {
		case share == auditNone:
		case r.action == "never" && share == auditAll && r.unsure == "":
			if perhaps != "" {
				return "", "", perhaps
			}
			return "", r.source + ": a never rule keeps it out of the log, for " + u.who, ""
		case r.action == "never":
			spared = cmp.Or(spared, r.source+": a never rule before the rule for a system call may keep events of it out of the log")
		case share == auditSome, !r.asksFor(u.needs):
		case r.unsure != "":
			perhaps = cmp.Or(perhaps, r.source+": whether auditctl loads the rule is not known ("+r.unsure+")")
		default:
			if why := cmp.Or(spared, st.excluded.of(u.events(arch, call))); why != "" {
				return "", "", why
			}
			return r.source, "", ""
		}
	}
	if perhaps != "" {
		return "", "", perhaps
	}
	programs := "64-bit programs (arch=b64)"
	if arch == "b32" {
		programs = "32-bit programs (arch=b32)"
	}
	return "", "no rule that is loaded records it for " + u.who + ", of " + programs, ""
}

// asksFor reports whether a rule has a filter for each of the fields, whatever it says about them.
func (r *auditRule) asksFor(names []string) bool {
	return !slices.ContainsFunc(names, func(name string) bool {
		return !slices.ContainsFunc(r.sent, func(f auditField) bool { return f.name == name })
	})
}

// hasCall reports whether the machine has a system call for the programs of an architecture; known is false when the machine is not known.
func (h *auditHost) hasCall(arch, call string) (has, known bool) {
	machines := h.b64
	if arch == "b32" {
		machines = h.b32
	}
	n := 0
	for _, m := range machines {
		if auditNames()[m][call] {
			n++
		}
	}
	return n > 0, n == 0 || n == len(machines)
}

// call tells which rules record one use of a system call, or why they do not (no) or why that is not known.
func (st *auditState) call(h *auditHost, use, call string) (sources []string, no, unknown string) {
	for _, arch := range []string{"b64", "b32"} {
		has, known := h.hasCall(arch, call)
		if !known {
			unknown = cmp.Or(unknown, "whether the machine has the system call "+call+" is not known")
		}
		if !has || !known {
			continue
		}
		for i := range auditUses[use] {
			source, no, why := st.recorded(h, &auditUses[use][i], arch, call)
			if no != "" {
				return nil, no, ""
			}
			unknown = cmp.Or(unknown, why)
			if source != "" && !slices.Contains(sources, source) {
				sources = append(sources, source)
			}
		}
	}
	return sources, "", unknown
}

// group is the answer for a group of system calls; unknown is why there is none.
func (st *auditState) group(h *auditHost, g auditCallGroup) (s facts.Setting, unknown string) {
	var sources, reasons []string
	missing := map[string][]string{} // the calls by the reason
	for _, call := range g.calls {
		found, no, why := st.call(h, g.use, call)
		if no != "" {
			if missing[no] == nil {
				reasons = append(reasons, no)
			}
			missing[no] = append(missing[no], call)
		}
		unknown = cmp.Or(unknown, why)
		for _, source := range found {
			if !slices.Contains(sources, source) {
				sources = append(sources, source)
			}
		}
	}
	if len(reasons) == 0 {
		return facts.Setting{Value: "yes", Explicit: true, Source: strings.Join(sources, ", ")}, unknown
	}
	for i, no := range reasons {
		reasons[i] = strings.Join(missing[no], ", ") + ": " + no
	}
	if st.stopped != "" {
		reasons = append(reasons, st.stopped)
	}
	return facts.Setting{Value: "no", Explicit: true, Source: strings.Join(reasons, "; ")}, ""
}

// Keys of Audit.Settings.
const (
	auditFailure  = "failure"
	auditLocked   = "immutable"
	auditLoginUID = "loginuid_immutable"
)

// describe writes what the rules say about system calls and about the audit system itself into a, and returns the fields that are not known.
func (st *auditState) describe(a *Audit, t *auditTree) (unknown, why []string) {
	for key, g := range auditCalls {
		if g.use == "cron" && (!t.hasPolicy() || t.noSelinux()) {
			why := "there is no policy of SELinux"
			if t.hasPolicy() {
				why = "the running kernel has no SELinux"
			}
			a.Calls[key] = facts.Setting{Value: "no", Explicit: true, Source: why + ", so no program has the type crond_t"}
			continue
		}
		s, reason := st.group(t.host, g)
		if reason != "" {
			unknown, why = append(unknown, "calls."+key), append(why, reason)
			continue
		}
		a.Calls[key] = s
	}
	a.Settings = map[string]facts.Setting{
		auditFailure:  {Value: "1", Source: "the default of the kernel: no line that is loaded has -f"},
		auditLocked:   {Value: "no", Source: "the last line that is loaded is not -e 2"},
		auditLoginUID: {Value: "no", Source: "no line that is loaded has --loginuid-immutable"},
	}
	for key, l := range st.settings {
		a.Settings[key] = facts.Setting{Value: l.text, Explicit: true, Source: l.source}
	}
	if st.stopped != "" {
		for key, s := range a.Settings {
			if !s.Explicit {
				s.Source += "; " + st.stopped
				a.Settings[key] = s
			}
		}
	}
	return unknown, why
}

// nothing says that nothing is recorded or set, for one reason.
func (a *Audit) nothing(why string) {
	no := facts.Setting{Value: "no", Explicit: true, Source: why}
	for key := range auditCalls {
		a.Calls[key] = no
	}
	a.Settings = map[string]facts.Setting{auditFailure: {Value: "none", Explicit: true, Source: why}, auditLocked: no, auditLoginUID: no}
}
