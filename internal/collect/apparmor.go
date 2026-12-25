package collect

import (
	"fmt"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/with-developer/vmsctl/internal/hostfs"
)

const (
	apparmorDir      = "/etc/apparmor.d"
	apparmorConf     = "/etc/apparmor/parser.conf"
	apparmorProfiles = "/sys/kernel/security/apparmor/profiles"
)

// apparmorEnforcing reports whether AppArmor enforces one profile or more. The running kernel tells, but only root, and not in a container, whose
// profiles are those of its host. Then, and for a mounted root, the files tell what apparmor.service loads. An error means that it is not known.
func apparmorEnforcing(h *hostfs.Host, k MACKernel) (bool, error) {
	if h.Live && k.Apparmor && !containerMarked(h.FS) {
		switch list, err := h.FS.ReadFile(apparmorProfiles); {
		case err == nil:
			return kernelEnforces(string(list)), nil
		default:
			enforcing, filesErr := filesEnforce(h.FS)
			if !enforcing && filesErr == nil { // the kernel may have others
				filesErr = fmt.Errorf("%s has no profile that is enforced, and those that the kernel has cannot be read: %w", apparmorDir, err)
			}
			return enforcing, filesErr
		}
	}
	return filesEnforce(h.FS)
}

// kernelEnforces reads the kernel's list of the loaded profiles, "name (mode)" lines. Children ("parent//child") are left out: they confine
// something only when their parent starts it. So are the profiles of other namespaces (":ns:..."), those of containers.
func kernelEnforces(list string) bool {
	for line := range strings.Lines(list) {
		line = strings.TrimSpace(line)
		at := strings.LastIndex(line, " (")
		if at < 0 || strings.Contains(line[:at], "//") || line[0] == ':' {
			continue
		}
		// In the user mode a program of the user answers for what the profile does not have.
		if slices.Contains([]string{"(enforce)", "(kill)", "(user)"}, line[at+1:]) {
			return true
		}
	}
	return false
}

// apparmorLoaders load profiles of their own, which are not in /etc/apparmor.d: snapd, container engines, libvirt and LXC.
var apparmorLoaders = []string{
	"/var/lib/snapd/apparmor/profiles", "/usr/bin/dockerd", "/usr/bin/containerd", "/usr/bin/podman", "/usr/bin/crio", "/usr/local/bin/k3s", "/usr/bin/lxc-start",
	"/opt/incus/bin/incusd", "/usr/libexec/incus/incusd", "/usr/sbin/libvirtd", "/usr/sbin/virtqemud",
}

// filesEnforce reports whether /etc/apparmor.d has a profile that apparmor_parser loads and does not take for one that only logs.
func filesEnforce(fsys hostfs.FS) (bool, error) {
	entries, err := fsys.ReadDir(apparmorDir)
	switch {
	case hostfs.IsMissing(err):
		return false, nil // AppArmor is not installed
	case err != nil:
		return false, err
	}
	conf, err := fsys.ReadFile(apparmorConf)
	if err != nil && !hostfs.IsMissing(err) {
		return false, err
	}
	var unsure error
	if apparmorConfComplain.Match(conf) {
		entries = nil
	}
	for _, e := range entries {
		file := path.Join(apparmorDir, e.Name())
		if apparmorSkips(e.Name()) || linked(fsys, "disable", e.Name()) || linked(fsys, "force-complain", e.Name()) {
			continue
		}
		info, err := fsys.Stat(file)
		if hostfs.IsMissing(err) || err == nil && !info.Mode.IsRegular() {
			continue
		}
		var data []byte
		if err == nil {
			data, err = fsys.ReadFile(file)
		}
		if err != nil {
			unsure = err
			continue
		}
		enforces, known := textEnforces(string(data))
		if enforces {
			return true, nil
		}
		if !known {
			unsure = fmt.Errorf("%s: includes a file that is not followed for its profiles", file)
		}
	}
	if unsure != nil {
		return false, unsure
	}
	for _, name := range apparmorLoaders {
		if _, err := fsys.Stat(name); !hostfs.IsMissing(err) {
			return false, fmt.Errorf("%s has no profile that is enforced, but %s is there, whose profiles are loaded from elsewhere", apparmorDir, name)
		}
	}
	return false, nil
}

// linked reports whether apparmor_parser finds the name of a file in the directory that turns its profiles off, or only logs. A link there that
// leads nowhere does not count.
func linked(fsys hostfs.FS, dir, name string) bool {
	_, err := fsys.Stat(path.Join(apparmorDir, dir, name))
	return err == nil
}

// apparmorConfComplain matches the option that makes every profile only log.
var apparmorConfComplain = regexp.MustCompile(`(?mi)^[ \t]*complain[ \t\r]*(#.*)?$`)

// apparmorSkips reports whether apparmor_parser leaves out a file of a directory: hidden ones, and what package managers and editors leave.
func apparmorSkips(name string) bool {
	return name[0] == '.' || name == "README" || slices.ContainsFunc([]string{
		".dpkg-new", ".dpkg-old", ".dpkg-dist", ".dpkg-bak", ".dpkg-remove", ".pacsave", ".pacnew", ".rpmnew", ".rpmsave", ".orig", ".rej", "~",
	}, func(suffix string) bool { return strings.HasSuffix(name, suffix) })
}

var (
	// apparmorFlags matches the flags of a profile, which are the last thing before its block. xattrs=(...) has other values.
	apparmorFlags = regexp.MustCompile(`(xattrs\s*=\s*)?\(([^()]*)\)\s*$`)
	// apparmorAssigns matches a line that gives a variable its values, up to where they start or later.
	apparmorAssigns = regexp.MustCompile(`(?:^|\n)[ \t]*[@$](?:\{\w+\}|\w+)[ \t]*\+?=[^\n]*$`)
	// apparmorInclude matches an include of a file, with the file.
	apparmorInclude = regexp.MustCompile(`(?m)^[ \t]*#?include[ \t]+(?:if[ \t]+exists[ \t]+)?[<"]?([^>"\s]+)`)
)

// textEnforces reports whether a file has a profile, not counting those inside others, that is neither in complain mode nor unconfined. It is
// not known when there is none and the file includes another one between its profiles, which may have some.
func textEnforces(text string) (enforces, known bool) {
	var head strings.Builder // what is outside of the blocks since the last one
	depth, globs, inWord, more := 0, 0, false, false
	for i := 0; i < len(text); i++ {
		c := text[i]
		switch {
		case c == '#' && !strings.HasPrefix(text[i:], "#include"):
			for i+1 < len(text) && text[i+1] != '\n' {
				i++
			}
			inWord, globs = false, 0
			continue
		case c == '\\':
			i++
			inWord = true
			continue
		case c == '"':
			end := strings.IndexByte(text[i+1:], '"')
			if end < 0 {
				return false, false
			}
			if depth == 0 {
				head.WriteString(text[i : i+end+2])
			}
			i += end + 1
			inWord = true
			continue
		case c == '{' && (inWord || depth == 0 && apparmorAssigns.MatchString(head.String())): // of a path or a variable
			globs++
		case c == '}' && globs > 0:
			globs--
		case c == '{':
			if depth == 0 {
				more = more || includesMore(head.String())
				m := apparmorFlags.FindStringSubmatch(head.String())
				if m == nil || m[1] != "" || !apparmorOnlyLogs(m[2]) {
					return true, true
				}
				head.Reset()
			}
			depth++
			continue
		case c == '}':
			depth = max(0, depth-1)
			inWord = false
			continue
		}
		if strings.IndexByte(" \t\r\n)", c) >= 0 {
			inWord, globs = false, 0
		} else {
			inWord = true
		}
		if depth == 0 {
			head.WriteByte(c)
		}
	}
	return false, !more && !includesMore(head.String())
}

// apparmorOnlyLogs reports whether the flags of a profile leave everything allowed.
func apparmorOnlyLogs(flags string) bool {
	return slices.ContainsFunc(strings.FieldsFunc(flags, func(r rune) bool { return strings.ContainsRune(", \t\r\n", r) }), func(flag string) bool {
		return flag == "complain" || flag == "unconfined" || flag == "default_allow"
	})
}

// includesMore reports whether text outside of the profiles includes a file that may have others: anything but the variables in tunables.
func includesMore(text string) bool {
	return slices.ContainsFunc(apparmorInclude.FindAllStringSubmatch(text, -1), func(m []string) bool {
		return !strings.HasPrefix(strings.TrimPrefix(m[1], apparmorDir+"/"), "tunables/")
	})
}
