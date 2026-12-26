package collect

import (
	"bytes"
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
	auditMaxFamily = 45   // the families of addresses that every C library and kernel has; Ubuntu 22.04 has one more
	auditUnset     = "4294967295"
)

// auditMachines are the names of machines that auditctl knows, and the one that it takes them for.
var auditMachines = map[string]string{
	"x86_64": "x86_64", "i386": "i386", "i486": "i386", "i586": "i386", "i686": "i386",
	"aarch64": "aarch64", "arm": "arm", "armv5tejl": "arm", "armv5tel": "arm", "armv6l": "arm", "armv7l": "arm",
}

// auditHost is what the values of a rule are looked up in.
type auditHost struct {
	b64, b32      []string          // the machine of 64-bit and of 32-bit programs; more than one when it is not known
	users, groups map[string]string // the ID of each name
	libraries     [][]byte          // libaudit, see auditLibraries
	has           map[string]bool   // whether they have a name, for those that were looked for
}

// auditMaxLibrary is more than ten times the size of libaudit in the supported distributions.
const auditMaxLibrary = 4 << 20

// auditLibraries returns the copies of libaudit for a machine where the dynamic linker looks for one: most often one, by two names. It
// returns none when one of them cannot be read.
func auditLibraries(fsys hostfs.FS, machine string) (libraries [][]byte) {
	for _, prefix := range []string{"/usr/local", "/usr", ""} {
		for _, dir := range []string{"/lib/" + machine + "-linux-gnu", "/lib64", "/lib"} {
			name := prefix + dir + "/libaudit.so.1"
			fi, err := fsys.Stat(name)
			if hostfs.IsMissing(err) {
				continue
			}
			if err != nil || fi.Size > auditMaxLibrary {
				return nil
			}
			data, err := fsys.ReadFile(name)
			if err != nil {
				return nil
			}
			if elfMachine(data) == machine && !slices.ContainsFunc(libraries, func(l []byte) bool { return bytes.Equal(l, data) }) {
				libraries = append(libraries, data)
			}
		}
	}
	return libraries
}

// elfMachine returns the machine of a 64-bit program or library, "" for one that this does not know.
func elfMachine(data []byte) string {
	if len(data) < 20 || string(data[:6]) != "\x7fELF\x02\x01" { // little-endian
		return ""
	}
	switch binary.LittleEndian.Uint16(data[18:]) {
	case 62:
		return "x86_64"
	case 183:
		return "aarch64"
	}
	return ""
}

func newAuditHost(fsys hostfs.FS) *auditHost {
	h := &auditHost{has: map[string]bool{}, b64: []string{"x86_64", "aarch64"}, b32: []string{"i386", "arm"}, users: accountIDs(fsys, "/etc/passwd"), groups: accountIDs(fsys, "/etc/group")}
	for _, program := range auditctlPrograms {
		data, _ := fsys.ReadFile(program)
		if i := slices.Index(h.b64, elfMachine(data)); i >= 0 {
			h.b64, h.b32 = h.b64[i:i+1], h.b32[i:i+1]
			h.libraries = auditLibraries(fsys, h.b64[0])
			break
		}
	}
	return h
}

// accountIDs are the names in /etc/passwd or /etc/group with the third field of their first line, "?" for one that has none. A name that is
// not there may still be known to a directory service.
func accountIDs(fsys hostfs.FS, file string) map[string]string {
	ids := map[string]string{}
	data, _ := fsys.ReadFile(file)
	for line := range strings.Lines(string(data)) {
		fields := strings.Split(strings.TrimSuffix(line, "\n"), ":")
		if len(fields) < 2 || fields[0] == "" || ids[fields[0]] != "" {
			continue
		}
		ids[fields[0]] = "?"
		if len(fields) > 2 && fields[2] != "" {
			ids[fields[0]] = fields[2]
		}
	}
	return ids
}

// takes returns why auditctl is not known to take all that a rule names, "" when it is. It writes the machine of a rule as b64 or b32 when
// it is that of the host.
func (h *auditHost) takes(r *auditRule) (why string) {
	const notMachine = "auditctl may not take its arch="
	machines := h.b64
	for i, f := range r.sent {
		if f.name != "arch" {
			if why := h.takesField(r.list, f); why != "" {
				return why
			}
			continue
		}
		machine := auditMachines[f.value]
		switch {
		case r.list != "exit" || f.op != "=" && f.op != "!=":
			return notMachine
		case f.value == "b64":
		case f.value == "b32":
			machines = h.b32
		case machine == "" || len(h.b64) > 1:
			return notMachine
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
		if call == "all" || err == nil && n < auditMaxCall || h.knowsLater("later", call) {
			continue
		}
		if slices.ContainsFunc(machines, func(m string) bool { return !auditNames()[m][call] }) {
			return "it has a system call that auditctl may not know on this machine"
		}
	}
	if slices.Contains(r.calls, "all") {
		r.calls = []string{"all"}
	}
	if len(r.sent) > auditMaxFields {
		return "it has too many filters"
	}
	return ""
}

// knowsLater reports whether the target's libaudit has a name that not every version has, of a section of auditnames.txt. Its tables hold
// the names with a zero before and after them. It has a table for each machine, but a name of these sections came into all of them at once.
func (h *auditHost) knowsLater(section, name string) bool {
	return auditNames()[section][name] && h.libraryHas(name)
}

func (h *auditHost) libraryHas(name string) bool {
	has, known := h.has[name]
	if !known {
		has = len(h.libraries) > 0 && !slices.ContainsFunc(h.libraries, func(l []byte) bool { return !bytes.Contains(l, []byte("\x00"+name+"\x00")) })
		h.has[name] = has
	}
	return has
}

// takesField returns why auditctl is not known to take a filter other than arch= on a list, "" when it is.
func (h *auditHost) takesField(list string, f auditField) (why string) {
	switch {
	case h.knowsField(list, f):
		return ""
	case f.name == "msgtype":
		return "it has a kind of message that auditctl may not know, or not on this list"
	case f.name == "compare":
		return "its -C is not one that auditctl takes"
	}
	return "auditctl or the kernel may not take its " + f.name + "= with this list, operator or value" // a name of auditFields
}

// knowsField reports whether auditctl and the kernel are known to take a filter on a list.
func (h *auditHost) knowsField(list string, f auditField) bool {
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
		return listed && compares && (number(f.value) || h.users[f.value] != "")
	case "gid", "egid", "sgid", "fsgid", "obj_gid":
		listed := exit || f.name != "obj_gid" && list == "task" || !files && f.name == "gid"
		n, _ := auditNumber(f.value)
		return listed && compares && n != auditUnset && (digits(f.value) || h.groups[f.value] != "")
	case "exit":
		return exit && compares && (number(f.value) || auditNames()["errno"][strings.TrimPrefix(f.value, "-")])
	case "msgtype":
		return (list == "exclude" || list == "user") && compares && (digits(f.value) || auditNames()["msgtype"][strings.ToUpper(f.value)] || h.knowsLater("later-msgtype", strings.ToUpper(f.value)))
	case "subj_role":
		return false // AppArmor takes the name of a profile that is loaded only
	case "subj_user", "subj_type", "subj_sen", "subj_clr":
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
	case "saddr_fam":
		n, err := strconv.ParseUint(f.value, 0, 32)
		return (exit || list == "task") && compares && err == nil && n < auditMaxFamily && h.libraryHas("saddr_fam")
	case "pid":
		return !files && compares && digits(f.value)
	}
	return false
}
