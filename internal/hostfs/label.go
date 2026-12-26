package hostfs

import "strings"

// labelReader is implemented by filesystems whose files can have a label of SELinux. Those of a container image have none: the
// host gives them theirs.
type labelReader interface {
	readLabel(name string) (string, error)
}

// ReadLabelType returns the type in the SELinux label of name ("bin_t" of system_u:object_r:bin_t:s0), following symbolic links, or ""
// when it has none. Like the mode, it is metadata: the denylist is about contents.
func ReadLabelType(fsys FS, name string) (string, error) {
	r, ok := fsys.(labelReader)
	if !ok {
		return "", nil
	}
	label, err := r.readLabel(name)
	if err != nil {
		return "", err
	}
	if parts := strings.SplitN(strings.TrimSuffix(label, "\x00"), ":", 4); len(parts) >= 3 {
		return parts[2], nil
	}
	return "", nil
}
