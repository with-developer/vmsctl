package collect

import (
	_ "embed"
	"encoding/binary"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/with-developer/vmsctl/internal/hostfs"
)

// This file tells whether auditctl and the kernel take the filters and the system calls of a rule: auditctl -R stops at a name that it
// does not know, and the rules after that are not loaded. What is not known to be taken is not read, so that nothing passes on it. All
// of it was tried on Ubuntu 22.04.

//go:embed auditnames.txt
var auditNamesFile string

// auditNames are the names of the sections of auditnames.txt.
var auditNames = sync.OnceValue(func() map[string]map[string]bool {
	names := map[string]map[string]bool{}
	var sections []string
	for line := range strings.Lines(auditNamesFile) {
		line = strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(line, "#"):
		case strings.HasPrefix(line, "["):
			sections = strings.Fields(strings.Trim(line, "[]"))
		default:
			for _, name := range strings.Fields(line) {
				for _, section := range sections {
					if names[section] == nil {
						names[section] = map[string]bool{}
					}
					names[section][name] = true
				}
			}
		}
	}
	return names
})

const (
	auditMaxFields = 63
	auditMaxCall   = 2048 // the numbers of system calls that a rule has room for
	auditUnset     = "4294967295"
)

// auditMachines are the names of machines that auditctl knows, and the one that it takes them for.
var auditMachines = map[string]string{
	"x86_64": "x86_64", "i386": "i386", "i486": "i386", "i586": "i386", "i686": "i386",
	"aarch64": "aarch64", "arm": "arm", "armv5tejl": "arm", "armv5tel": "arm", "armv6l": "arm", "armv7l": "arm",
}

// auditHost is what the values of a rule are looked up in.
type auditHost struct {
	b64, b32      []string // the machine of 64-bit and of 32-bit programs; more than one when it is not known
	users, groups map[string]bool
}

func newAuditHost(fsys hostfs.FS) *auditHost {
	h := &auditHost{b64: []string{"x86_64", "aarch64"}, b32: []string{"i386", "arm"}, users: accountNames(fsys, "/etc/passwd"), groups: accountNames(fsys, "/etc/group")}
	for _, program := range auditctlPrograms {
		data, err := fsys.ReadFile(program)
		if err != nil || len(data) < 20 || string(data[:6]) != "\x7fELF\x02\x01" { // a 64-bit program, little-endian
			continue
		}
		switch binary.LittleEndian.Uint16(data[18:]) {
		case 62:
			h.b64, h.b32 = h.b64[:1], h.b32[:1]
		case 183:
			h.b64, h.b32 = h.b64[1:], h.b32[1:]
		}
		break
	}
	return h
}

// accountNames are the names in /etc/passwd or /etc/group. One that is not there may still be known to a directory service.
func accountNames(fsys hostfs.FS, file string) map[string]bool {
	names := map[string]bool{}
	data, _ := fsys.ReadFile(file)
	for line := range strings.Lines(string(data)) {
		if name, _, ok := strings.Cut(line, ":"); ok && name != "" {
			names[name] = true
		}
	}
	return names
}

// takes reports whether auditctl is known to take all that a rule names. It writes the machine of a rule as b64 or b32 when it is that
// of the host.
func (h *auditHost) takes(r *auditRule) bool {
	machines := h.b64
	for i, f := range r.sent {
		if f.name != "arch" {
			if !h.takesField(r.list, f) {
				return false
			}
			continue
		}
		machine := auditMachines[f.value]
		switch {
		case r.list != "exit" || f.op != "=" && f.op != "!=":
			return false
		case f.value == "b64":
		case f.value == "b32":
			machines = h.b32
		case machine == "" || len(h.b64) > 1:
			return false
		case machine == h.b64[0]:
			f.value = "b64"
		case machine == h.b32[0]:
			f.value, machines = "b32", h.b32
		default:
			f.value, machines = machine, []string{machine}
		}
		r.sent[i], r.arch = f, f.value
	}
	for _, call := range r.calls {
		n, err := strconv.ParseUint(call, 10, 32)
		if call == "all" || err == nil && n < auditMaxCall {
			continue
		}
		if slices.ContainsFunc(machines, func(m string) bool { return !auditNames()[m][call] }) {
			return false
		}
	}
	return len(r.sent) <= auditMaxFields
}

// takesField reports whether auditctl is known to take a filter other than arch= on a list.
func (h *auditHost) takesField(list string, f auditField) bool {
	exit, files := list == "exit", list == "filesystem"
	equal := f.op == "=" || f.op == "!="
	compares := f.op != "&" && f.op != "&="
	digits := func(v string) bool { _, err := strconv.ParseUint(v, 0, 32); return err == nil }
	number := func(v string) bool { return digits(strings.TrimPrefix(v, "-")) }
	switch f.name {
	case "path", "dir", "perm":
		return exit
	case "key":
		return true
	case "compare":
		a, b, _ := strings.Cut(f.value, " ")
		uids, gids := []string{"uid", "euid", "suid", "fsuid", "auid", "loginuid", "obj_uid"}, []string{"gid", "egid", "sgid", "fsgid", "obj_gid"}
		return exit && a != b && a+b != "auidloginuid" && (slices.Contains(uids, a) && slices.Contains(uids, b) || slices.Contains(gids, a) && slices.Contains(gids, b))
	case "uid", "auid", "loginuid", "euid", "suid", "fsuid", "obj_uid":
		listed := exit || f.name != "obj_uid" && list == "task" || !files && (f.name == "uid" || f.name == "auid" || f.name == "loginuid")
		if n, _ := auditNumber(f.value); n == auditUnset { // only the user ID of the login can be unset
			return listed && equal && (f.name == "auid" || f.name == "loginuid")
		}
		return listed && compares && (number(f.value) || h.users[f.value])
	case "gid", "egid", "sgid", "fsgid", "obj_gid":
		listed := exit || f.name != "obj_gid" && list == "task" || !files && f.name == "gid"
		n, _ := auditNumber(f.value)
		return listed && compares && n != auditUnset && (digits(f.value) || h.groups[f.value])
	case "exit":
		return exit && compares && (number(f.value) || auditNames()["errno"][strings.TrimPrefix(f.value, "-")])
	case "msgtype":
		return (list == "exclude" || list == "user") && compares && (digits(f.value) || auditNames()["msgtype"][strings.ToUpper(f.value)])
	case "subj_user", "subj_role", "subj_type", "subj_sen", "subj_clr":
		return (exit || list == "exclude" || list == "user") && equal
	case "obj_user", "obj_role", "obj_type", "obj_lev_low", "obj_lev_high":
		return exit && equal
	case "exe":
		return (exit || list == "exclude") && equal && f.value[0] == '/' && !strings.HasSuffix(f.value, "/")
	case "filetype":
		return exit && f.op == "=" && slices.Contains([]string{"file", "dir", "socket", "link", "character", "block", "fifo"}, f.value)
	case "fstype":
		return files && equal && (f.value == "tracefs" || f.value == "debugfs" || digits(f.value))
	case "a0", "a1", "a2", "a3":
		return exit && number(f.value)
	case "sessionid":
		return (exit || list == "exclude" || list == "user") && compares && digits(f.value)
	case "inode":
		return exit && equal && digits(f.value)
	case "devmajor", "devminor", "success", "ppid", "pers":
		return exit && compares && digits(f.value)
	case "pid":
		return !files && compares && digits(f.value)
	}
	return false
}
