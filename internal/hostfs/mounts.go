package hostfs

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"path"
	"slices"
	"strconv"
	"strings"
)

// Mount is one filesystem mounted in the target.
type Mount struct {
	// Path is the mount point as a target path ("/" is the target's root).
	Path string
	// Type is the filesystem type, e.g. ext4, proc, nfs4, fuse.sshfs.
	Type   string
	Source string
	// ID and Parent are the numbers of this mount and of the one that it is on, and Device is the major:minor of its file system.
	ID, Parent int
	Device     string
	// Root is the directory of the file system that is mounted: another one than "/" for a bind mount or a subvolume.
	Root string
	// Options are those of this mount, with nodev, nosuid and noexec, and not those of its file system, which can name an account.
	Options []string
	// ReadOnly is true when the file system itself is read-only, as after an error on its disk: Options can have "rw" then.
	ReadOnly bool
}

// ParseMountinfo reads /proc/<pid>/mountinfo (proc(5)) and returns the
// mounts at or below root, with their mount points as target paths, in the
// order they were mounted. Later mounts on the same point hide earlier ones.
func ParseMountinfo(data []byte, root string) ([]Mount, error) {
	var out []Mount
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 0, 4096), 1<<20)
	for line := 1; sc.Scan(); line++ {
		// ID parent major:minor root mount-point options [optional...] - type source super-options
		// The kernel escapes a blank in a name, but not what else Unicode calls a space, and a user can name a directory so. A source
		// can be empty.
		f := strings.Split(sc.Text(), " ")
		sep := -1
		for i := 6; i < len(f); i++ {
			if f[i] == "-" {
				sep = i
				break
			}
		}
		if len(f) < 7 || sep < 0 || sep+2 >= len(f) {
			return nil, fmt.Errorf("mountinfo line %d: unexpected format", line)
		}
		point, err := unescapeMountPath(f[4])
		if err != nil {
			return nil, fmt.Errorf("mountinfo line %d: %w", line, err)
		}
		rel, ok := belowRoot(point, root)
		if !ok {
			continue
		}
		id, err1 := strconv.Atoi(f[0])
		parent, err2 := strconv.Atoi(f[1])
		if err := errors.Join(err1, err2); err != nil {
			return nil, fmt.Errorf("mountinfo line %d: unexpected format", line)
		}
		readOnly := sep+3 < len(f) && slices.Contains(strings.Split(f[sep+3], ","), "ro")
		out = append(out, Mount{ReadOnly: readOnly, Path: rel, Type: f[sep+1], Source: f[sep+2], ID: id, Parent: parent, Device: f[2], Root: f[3], Options: strings.Split(f[5], ",")})
	}
	return out, sc.Err()
}

// MountTable finds the mounts that can be seen in a list of ParseMountinfo: one that is mounted later on the same point, or on a directory
// above it, hides those that were there.
type MountTable struct{ on map[int][]Mount } // by the ID of the mount that they are on, noMount for those on none of the list

const noMount = -1

// NewMountTable returns the table of mounts.
func NewMountTable(mounts []Mount) *MountTable {
	t := &MountTable{on: map[int][]Mount{}}
	ids := map[int]bool{}
	for _, m := range mounts {
		ids[m.ID] = true
	}
	for _, m := range mounts {
		parent := m.Parent
		if !ids[parent] || parent == m.ID {
			parent = noMount
		}
		t.on[parent] = append(t.on[parent], m)
	}
	return t
}

// Of returns the mount that a path without symbolic links is on; false when it is on none of the list.
func (t *MountTable) Of(p string) (at Mount, ok bool) {
	at.ID = noMount
	for seen := map[int]bool{}; ; {
		var next *Mount
		for i, m := range t.on[at.ID] {
			// The one nearest to the top is met first on the way to p, and of two on the same point the later one.
			if _, below := belowRoot(p, m.Path); below && !seen[m.ID] && (next == nil || len(m.Path) <= len(next.Path)) {
				next = &t.on[at.ID][i]
			}
		}
		if next == nil {
			return at, ok
		}
		at, ok = *next, true
		seen[at.ID] = true
	}
}

// belowRoot returns p as a path relative to root, if it is root or below.
func belowRoot(p, root string) (string, bool) {
	root = path.Clean(root)
	switch {
	case root == "/":
		return p, true
	case p == root:
		return "/", true
	case strings.HasPrefix(p, root+"/"):
		return p[len(root):], true
	}
	return "", false
}

// unescapeMountPath undoes the octal escapes (\040 for a space) of
// mountinfo paths.
func unescapeMountPath(s string) (string, error) {
	if !strings.Contains(s, `\`) {
		return s, nil
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' {
			b.WriteByte(s[i])
			continue
		}
		if i+4 > len(s) {
			return "", fmt.Errorf("bad escape in %q", s)
		}
		n, err := strconv.ParseUint(s[i+1:i+4], 8, 8)
		if err != nil {
			return "", fmt.Errorf("bad escape in %q", s)
		}
		b.WriteByte(byte(n))
		i += 3
	}
	return b.String(), nil
}
