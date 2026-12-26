package collect

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"path"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/with-developer/vmsctl/internal/hostfs"
)

const (
	apparmorDir      = "/etc/apparmor.d"
	apparmorConf     = "/etc/apparmor/parser.conf"
	apparmorProfiles = "/sys/kernel/security/apparmor/profiles"
)

// apparmorEnforcing reports whether AppArmor enforces one profile or more. The running kernel tells, but only root, and not in a container, whose
// profiles are those of its host. Then, and for a mounted root, the files tell what apparmor.service loads. An error means that it is not known.
func apparmorEnforcing(ctx context.Context, h *hostfs.Host, k MACKernel) (bool, error) {
	if !h.Live || !k.Apparmor || containerMarked(h.FS) {
		return filesEnforce(ctx, h.FS)
	}
	list, listErr := h.FS.ReadFile(apparmorProfiles)
	if listErr == nil {
		return kernelEnforces(string(list)), nil
	}
	enforcing, err := filesEnforce(ctx, h.FS)
	if !enforcing && err == nil { // the kernel may have others
		err = fmt.Errorf("%s has no profile that is enforced, and those that the kernel has cannot be read: %w", apparmorDir, listErr)
	}
	return enforcing, err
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

// apparmorLoaders load profiles of their own, which are not in /etc/apparmor.d: container engines, LXC and libvirt. So does snapd.
var apparmorLoaders = []string{"dockerd", "containerd", "podman", "crio", "k3s", "k0s", "rke2", "lxc-start", "incusd", "libvirtd", "virtqemud"}

// apparmorLoader returns the first of them that is there, "" when none is.
func apparmorLoader(fsys hostfs.FS) string {
	files := []string{"/var/lib/snapd/apparmor/profiles"}
	for _, name := range apparmorLoaders {
		for _, dir := range []string{"/usr/bin", "/usr/sbin", "/usr/local/bin", "/usr/local/sbin", "/usr/libexec/incus", "/opt/incus/bin"} {
			files = append(files, path.Join(dir, name))
		}
	}
	for _, file := range files {
		if _, err := fsys.Stat(file); !hostfs.IsMissing(err) {
			return file
		}
	}
	return ""
}

// filesEnforce reports whether /etc/apparmor.d has a profile that apparmor_parser loads and does not take for one that only logs.
func filesEnforce(ctx context.Context, fsys hostfs.FS) (bool, error) {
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
	tunables := false // a file that counts includes some
	for _, e := range entries {
		file := path.Join(apparmorDir, e.Name())
		if err := ctx.Err(); err != nil {
			return false, err
		}
		if apparmorSkips(e.Name()) {
			continue
		}
		if off, err := turnedOff(fsys, e.Name()); off || err != nil {
			unsure = cmp.Or(err, unsure)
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
			unsure = fmt.Errorf("%s: includes a file that is not followed for its profiles, or has one with the name of a child (a//b)", file)
		}
		tunables = tunables || strings.Contains(string(data), "tunables/")
	}
	if tunables && unsure == nil {
		unsure = tunablesWithProfiles(ctx, fsys)
	}
	if unsure != nil {
		return false, unsure
	}
	if name := apparmorLoader(fsys); name != "" {
		return false, fmt.Errorf("%s has no profile that is enforced, but %s is there, whose profiles are loaded from elsewhere", apparmorDir, name)
	}
	return false, nil
}

// tunablesWithProfiles returns an error when a file in the tunables, which includesMore takes for variables only, may have a profile.
func tunablesWithProfiles(ctx context.Context, fsys hostfs.FS) error {
	res, err := hostfs.Walk(ctx, fsys, apparmorDir+"/tunables", hostfs.WalkOptions{MaxEntries: 10_000, Timeout: 10 * time.Second}, func(fi hostfs.FileInfo) error {
		info, err := fsys.Stat(fi.Path) // what a link leads to
		if hostfs.IsMissing(err) || err == nil && info.IsDir() {
			return nil
		}
		data, err := fsys.ReadFile(fi.Path)
		if err != nil {
			return err
		}
		if enforces, known := textEnforces(string(data)); enforces || !known {
			return fmt.Errorf("%s: may have a profile, which is not followed there", info.Path)
		}
		return nil
	})
	switch {
	case hostfs.IsMissing(err):
		return nil
	case err == nil && !res.Complete:
		return errors.New(res.Problems[0])
	}
	return err
}

// turnedOff reports whether apparmor_parser finds the name of a file in a directory that turns its profiles off or makes them only log. A link
// there that leads nowhere does not count, but one to /dev/null does, which a mounted root may not have. An error means that it is not known.
func turnedOff(fsys hostfs.FS, name string) (bool, error) {
	for _, dir := range []string{"disable", "force-complain"} {
		link := path.Join(apparmorDir, dir, name)
		if _, err := fsys.Stat(link); !hostfs.IsMissing(err) {
			return err == nil, err
		}
		if target, err := fsys.ReadLink(link); err == nil && isDevNull(path.Dir(link), target) {
			return true, nil
		}
	}
	return false, nil
}

// apparmorConfComplain matches the option that makes every profile only log. apparmor_parser takes it with any value, "no" as well, and with
// no other letter in capitals than the first.
var apparmorConfComplain = regexp.MustCompile(`(?m)^[ \t\r]*[Cc]omplain(?:[ \t\r=]|$)`)

// apparmorSkips reports whether apparmor_parser leaves out a file of a directory: hidden ones, and what package managers and editors leave.
func apparmorSkips(name string) bool {
	return name[0] == '.' || name == "README" || slices.ContainsFunc([]string{
		".dpkg-new", ".dpkg-old", ".dpkg-dist", ".dpkg-bak", ".dpkg-remove", ".pacsave", ".pacnew", ".rpmnew", ".rpmsave", ".orig", ".rej", "~",
	}, func(suffix string) bool { return strings.HasSuffix(name, suffix) })
}

var (
	// apparmorFlags matches the flags of a profile, which are the last thing before its block. xattrs=(...) has other values.
	apparmorFlags = regexp.MustCompile(`(xattrs\s*=\s*)?\(([^()]*)\)\s*$`)
	// apparmorAssigns matches the start of a line that gives a variable its values.
	apparmorAssigns = regexp.MustCompile(`^[ \t]*[@$](?:\{\w+\}|\w+)[ \t]*\+?=`)
	// apparmorInclude matches an include of a file, with the file.
	apparmorInclude = regexp.MustCompile(`(?m)^[ \t]*#?include(?:[ \t]+(?:if[ \t]+exists[ \t]*)?[<"]?|[<"])([^>"\s]+)`)
	// apparmorBefore matches a statement that can be before the header of a profile, also on the same line, and apparmorName the name in the header.
	apparmorBefore = regexp.MustCompile(`^\s*(?:[@$](?:\{\w+\}|\w+)[ \t]*\+?=[^\n]*|#?include\b[ \t]*(?:if[ \t]+exists[ \t]*)?(?:<[^>\n]*>|"[^"\n]*"|[^\s<"]+)|(?:abi|alias)[ \t][^,\n]*,)`)
	apparmorName   = regexp.MustCompile(`^\s*(?:profile\s+)?("[^"]+"|\S+)`)
)

// textEnforces reports whether a file has a profile, not counting those inside others, that is neither in complain mode nor unconfined. It is
// not known when there is none and the file includes another one between its profiles, which may have some, or has one with the name of a child ("a//b").
func textEnforces(text string) (enforces, known bool) {
	var head strings.Builder // what is outside of the blocks since the last one
	line := 0                // where its last line starts
	depth, globs, inWord, more, assigns := 0, 0, false, false, false
	for i := 0; i < len(text); i++ {
		c := text[i]
		if c == '{' && depth == 0 && !inWord && !assigns { // looked at once a line: what is no assignment begins a block
			assigns = apparmorAssigns.MatchString(head.String()[line:])
		}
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
		case c == '{' && (inWord || depth == 0 && assigns): // of a path or a variable
			globs++
		case c == '}' && globs > 0:
			globs--
		case c == '{':
			if depth == 0 {
				more = more || includesMore(head.String())
				m := apparmorFlags.FindStringSubmatch(head.String())
				if m == nil || m[1] != "" || !apparmorOnlyLogs(m[2]) {
					header := head.String()
					for at := apparmorBefore.FindStringIndex(header); at != nil; at = apparmorBefore.FindStringIndex(header) {
						header = header[at[1]:]
					}
					name := apparmorName.FindStringSubmatch(header)
					switch {
					case name != nil && strings.HasPrefix(strings.Trim(name[1], `"`), ":"): // of another namespace (":ns:a"), which kernelEnforces does not count either
					case name == nil, strings.Contains(name[1], "//"): // the kernel may refuse a child without its parent, and kernelEnforces does not count it
						more = true
					default:
						return true, true
					}
				}
				head.Reset()
				line = 0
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
			if c == '\n' {
				line, assigns = head.Len(), false
			}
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
	return strings.Contains(text, "include") && slices.ContainsFunc(apparmorInclude.FindAllStringSubmatch(text, -1), func(m []string) bool {
		return !strings.HasPrefix(path.Clean(strings.TrimPrefix(m[1], apparmorDir+"/")), "tunables/")
	})
}
