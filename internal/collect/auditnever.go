package collect

import (
	"cmp"
	"context"
	"path"
	"slices"
	"strconv"
	"strings"

	"github.com/with-developer/vmsctl/internal/hostfs"
)

// This file tells which events a rule keeps out of the audit log for paths that it does not name: a "never" rule of the exit list without
// a path, such as the ones for the noise of chrony or VMware Tools, or a rule of the exclude list. A never rule for a directory is one of
// them too, as an event can be about a file in it and another one: a script that names the program of a rule in its first line, or a file
// that is made through a link. The kernel gives every rule of the exit list a number in the order of the rules (a rule of -A before all
// others), and of the rules that match an event the first one decides, whether it is a rule for a path or not (audit_add_rule and
// audit_filter_rules in Linux 3.10 to 7.0). So a never rule makes no difference for the rules before it. The exclude list is looked at for
// every record of an event, so it is before all of them.

// auditEvents is a set of kinds of events: what programs of an architecture do, for a user who logged in (as the auid filters of the STIG
// say it) or for others. The low four bits are for what is done with files, and the high four for running a program.
type auditEvents uint8

const (
	auditUsers64 auditEvents = 0x11 << iota
	auditOthers64
	auditUsers32
	auditOthers32

	auditUsers  = auditUsers64 | auditUsers32
	auditOthers = auditOthers64 | auditOthers32
	auditB64    = auditUsers64 | auditOthers64
	auditB32    = auditUsers32 | auditOthers32
	auditOnFile = auditEvents(0x0f)
	auditOnRun  = auditEvents(0xf0)
)

// auditMinUser is the first user ID of the STIG's filter for users who logged in.
const auditMinUser = 1000

// events are the kinds of events that the arch=, auid and perm= filters of a rule leave.
func (r auditRule) events() auditEvents {
	events, person, set := auditB64|auditB32, false, false
	for _, f := range r.sent {
		if f.name == "arch" && f.op == "=" {
			switch f.value {
			case "b64":
				events &= auditB64
			case "b32":
				events &= auditB32
			}
		}
		if f.name != "auid" && f.name != "loginuid" {
			continue
		}
		value, form := auditNumber(f.value)
		id, err := strconv.ParseUint(value, 10, 32)
		if form != '1' || err != nil {
			continue
		}
		unset := value == auditUnset
		switch {
		case f.op == "=" && (unset || id < auditMinUser), f.op == "<" && id <= auditMinUser, f.op == "<=" && id < auditMinUser:
			events &= auditOthers
		case f.op == "=":
			events &= auditUsers
		case f.op == ">=" && id >= auditMinUser:
			person = true // or unset, which is the highest number
		case f.op == "!=" && unset:
			set = true
		}
	}
	if person && set {
		events &= auditUsers
	}
	switch {
	case r.perms == "x":
		events &= auditOnRun
	case r.perms != "" && !strings.Contains(r.perms, "x"):
		events &= auditOnFile
	}
	return events
}

// auditNoFile are system calls that no rule with perm= is about, on any machine: they are not in the classes of the kernel for reading,
// writing and changing the attributes of files (include/asm-generic/audit_*.h), and they open and run none. A never rule for one of them
// keeps out no event of a rule for a path. Those that set the clock and those of the network are the ones that never rules are written for, and
// rt_sigreturn is in 70-einval.rules of the audit package.
var auditNoFile = map[string]bool{
	"adjtimex": true, "clock_adjtime": true, "clock_settime": true, "settimeofday": true, "stime": true,
	"accept": true, "accept4": true, "connect": true, "recvfrom": true, "recvmsg": true, "sendmsg": true, "sendto": true, "socket": true, "socketpair": true, "rt_sigreturn": true,
}

// hides returns the kinds of events of files, but for those of its own directory, that a rule may keep out of the log. passes is true when auditctl passes over
// a rule that it cannot load.
func (t *auditTree) hides(r auditRule, passes bool) auditEvents {
	arch, perm, kind := false, false, false
	for _, f := range r.sent {
		switch {
		case f.name == "exe" && f.op == "=" && t.noProgram(f.value):
			return 0
		case f.name == "subj_type" && r.list == "exit" && passes && !t.hasPolicy():
			// Without SELinux no process has a type, and the filter matches nothing. (On the exclude list the kernel goes on with what the
			// filter before it said.) A kernel with SELinux and no policy refuses the rule, so it counts only when auditctl goes on then.
			return 0
		case f.name == "arch" && f.op == "=":
			arch = true
		case f.name == "perm":
			perm = true // audit 3.1 adds the system calls of the permissions
		case f.name == "msgtype":
			kind = true
		}
	}
	if kind {
		return auditB64 | auditB32 // Linux 3.10 looks at no other filter of such a rule
	}
	// Without arch=, the number of the system call can be another one's for 32-bit programs.
	events := r.events()
	if arch && !perm && len(r.calls) > 0 {
		if !slices.ContainsFunc(r.calls, func(call string) bool { return !auditNoFile[call] }) {
			return 0
		}
		if !slices.ContainsFunc(r.calls, func(call string) bool {
			return call == "all" || call == "execve" || call == "execveat" || isDigit(call[0])
		}) {
			events &= auditOnFile
		}
	}
	return events
}

// noProgram reports whether a program is known not to be there, as one of a rule set that was written for other hosts: no process runs it.
// The kernel notices when it comes, so only root may be able to put it there.
func (t *auditTree) noProgram(name string) bool {
	dir, _, refused, unknown := t.parent(name)
	if refused != "" || unknown != "" || !dir.found || !t.live && !t.hasEntries(dir.path) || slices.Contains(auditRuntime, dir.path) {
		return false
	}
	for at := dir.path; ; at = path.Dir(at) {
		if e := t.entry(at); e.err != nil || e.fi.UID != 0 || e.fi.Perm()&0o022 != 0 {
			return false
		}
		if at == "/" {
			break
		}
	}
	p := t.look(name)
	return p.err == nil && !p.found
}

// hasSelinuxPolicy reports whether there is a policy that SELinux can load at boot, or that is not known.
func hasSelinuxPolicy(fsys hostfs.FS) bool {
	const dir = "/etc/selinux"
	types, err := fsys.ReadDir(dir)
	if err != nil {
		return !hostfs.IsMissing(err)
	}
	return slices.ContainsFunc(types, func(e hostfs.FileInfo) bool {
		_, err := fsys.Stat(dir + "/" + e.Name() + "/policy")
		return err == nil || !hostfs.IsMissing(err)
	})
}

// byLabel reports whether a rule has a filter by a label of SELinux.
func (r auditRule) byLabel() bool {
	return slices.ContainsFunc(r.sent, func(f auditField) bool {
		return strings.HasPrefix(f.name, "subj_") || strings.HasPrefix(f.name, "obj_") && f.name != "obj_uid" && f.name != "obj_gid"
	})
}

// kernelWithoutSelinux reports whether the running kernel is known to have no SELinux, or to have been started with it off.
func kernelWithoutSelinux(ctx context.Context, h *hostfs.Host) bool {
	got, err := macCollector{}.Collect(ctx, h)
	if err != nil {
		return false
	}
	kernel := got.Value.(*MAC).Kernel
	return kernel.Known && !kernel.Selinux
}

// takesLabels reports whether the kernel is known to take the rules with a filter by a label of SELinux when they are loaded. A kernel
// without SELinux, or with it off, does, and one that has the policy does, but one with SELinux and no policy refuses them: that is how
// Enterprise Linux 9 runs with SELINUX=disabled (selinux_audit_rule_init says EOPNOTSUPP, any other failure is EINVAL, which is passed over).
func takesLabels(ctx context.Context, h *hostfs.Host) bool {
	got, err := macCollector{}.Collect(ctx, h)
	if err != nil {
		return false
	}
	mac := got.Value.(*MAC)
	if mac.Kernel.Known && !mac.Kernel.Selinux {
		return true
	}
	mode := mac.Selinux.Settings["mode"].Value
	if mode != "enforcing" && mode != "permissive" || slices.ContainsFunc(got.Unknown, func(f string) bool { return strings.HasPrefix(f, "selinux") }) {
		return false
	}
	_, err = h.FS.Stat(path.Join("/etc/selinux", cmp.Or(mac.Selinux.Settings["type"].Value, "targeted"), "policy"))
	return err == nil
}

// auditSparing are rules that may keep events out, each with the kinds of events that none before it keeps out, and what to say about it.
type auditSparing []auditSpares

type auditSpares struct {
	events auditEvents
	why    string
}

func (s *auditSparing) add(events auditEvents, why string) {
	for _, one := range *s {
		events &^= one.events
	}
	if events != 0 {
		*s = append(*s, auditSpares{events, why})
	}
}

// of says which rule may keep out some of the events, "" when none does.
func (s auditSparing) of(events auditEvents) string {
	for _, one := range s {
		if one.events&events != 0 {
			return one.why
		}
	}
	return ""
}
