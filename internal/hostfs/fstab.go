package hostfs

import (
	"bytes"
	"errors"
	"io/fs"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Fstab is where the file systems are listed that a boot mounts. Its options can have a password (cifs), and so can the address of a share,
// so it is on the denylist (ADR 0004) and only this parser reads it.
const Fstab = "/etc/fstab"

// FstabEntry is one line of /etc/fstab, without what can be a secret: of the options there are only those that MountOptions has.
type FstabEntry struct {
	// Path is the mount point.
	Path string
	// Type is the file system type as written ("auto"), "" when it is not one.
	Type string
	// Device is the disk that the line names (/dev/sda1, UUID=...), "" for anything else, such as a share. It is for comparing and
	// looking the disk up, not for showing.
	Device string
	// NFS is true for a share of an NFS server.
	NFS bool
	// BindFrom is the directory that a bind mount shows. It is not for showing either.
	BindFrom string
	Options  MountOptions
	// Source is file:line.
	Source string
}

// MountOptions are the options of a mount that a check asks about.
type MountOptions struct {
	Nodev, Nosuid, Noexec bool
	// Bind is true for a bind mount: it has the options of the mount that it shows. With Replaces, an option that is one of the kernel, the
	// mount command of Enterprise Linux 9 (util-linux 2.37) replaces them all, and a later one (2.42) adds to them.
	Bind, Replaces bool
	// NoAuto is true for a file system that is not mounted at boot, and Automount for one that is mounted when it is first used.
	NoAuto, Automount bool
}

// kernelFlags are the options that are flags of a mount.
var kernelFlags = strings.Fields("ro nodev dev nosuid suid noexec exec user users owner group atime noatime diratime nodiratime relatime norelatime strictatime " +
	"nostrictatime symfollow nosymfollow")

// ParseMountOptions reads a list of options as mount(8) does (compared with util-linux 2.37): the last of nodev and dev counts, user and
// users stand for all three, owner and group for nodev and nosuid, and defaults changes none of them.
func ParseMountOptions(s string) MountOptions {
	var o MountOptions
	quoted := false // SELinux contexts have commas in quotes
	for _, word := range strings.FieldsFunc(s, func(r rune) bool {
		quoted = quoted != (r == '"')
		return r == ',' && !quoted
	}) {
		if slices.Contains(kernelFlags, word) {
			o.Replaces = true
		}
		switch word {
		case "nodev", "dev":
			o.Nodev = word == "nodev"
		case "nosuid", "suid":
			o.Nosuid = word == "nosuid"
		case "noexec", "exec":
			o.Noexec = word == "noexec"
		case "user", "users":
			o.Nodev, o.Nosuid, o.Noexec = true, true, true
		case "owner", "group":
			o.Nodev, o.Nosuid = true, true
		case "bind", "rbind":
			o.Bind = true
		case "noauto", "auto":
			o.NoAuto = word == "noauto"
		case "x-systemd.automount", "comment=systemd.automount":
			o.Automount = true
		}
	}
	return o
}

var fsTypeRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._,-]{0,60}$`)

// DeviceName is a disk as /etc/fstab and mount units name one, by its path or by a tag, "" when s names something else, which can hold a
// secret.
func DeviceName(s string) string {
	tag, _, ok := strings.Cut(s, "=")
	if strings.HasPrefix(s, "/dev/") || ok && slices.Contains([]string{"UUID", "LABEL", "PARTUUID", "PARTLABEL", "ID"}, tag) {
		return strings.ReplaceAll(s, `"`, "")
	}
	return ""
}

// BindFrom is the directory that a bind mount shows, "" for another mount.
func BindFrom(source string, o MountOptions) string {
	if !o.Bind || !path.IsAbs(source) {
		return ""
	}
	return path.Clean(source)
}

// IsNFS reports whether a file system of this type and source is a share of an NFS server; mount(8) guesses it from host:/path when there is
// no type.
func IsNFS(fsType, source string) bool {
	if fsType == "" || fsType == "auto" {
		return !strings.HasPrefix(source, "/") && strings.Contains(source, ":/") && !strings.Contains(source, "://")
	}
	types := strings.Split(fsType, ",")
	return slices.Contains(types, "nfs") || slices.Contains(types, "nfs4")
}

// FSType is a file system type, "" when s is something else: the options, in a line that lacks a field.
func FSType(s string) string {
	if !fsTypeRe.MatchString(s) {
		return ""
	}
	return s
}

// ReadFstab returns the file systems of /etc/fstab, without swap and other lines that have no mount point; none when there is no such file.
func ReadFstab(fsys FS) (entries []FstabEntry, err error) {
	sr, ok := fsys.(sensitiveReader)
	if !ok {
		return nil, &fs.PathError{Op: "read", Path: Fstab, Err: errors.ErrUnsupported}
	}
	data, err := sr.readFstab(Fstab)
	if IsMissing(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer clear(data)
	n := 0
	for line := range bytes.Lines(data) {
		n++
		f := strings.FieldsFunc(strings.TrimSuffix(string(line), "\n"), func(r rune) bool { return r == ' ' || r == '\t' })
		if len(f) == 0 || f[0][0] == '#' {
			continue
		}
		f = append(f, "", "", "") // systemd tries a line without a type or options, too
		device, point, fsType := unescapeFstab(f[0]), unescapeFstab(f[1]), FSType(f[2])
		if !path.IsAbs(point) || fsType == "swap" {
			continue
		}
		e := FstabEntry{
			Path: path.Clean(point), Type: fsType, Device: DeviceName(device), NFS: IsNFS(fsType, device),
			Options: ParseMountOptions(unescapeFstab(f[3])), Source: Fstab + ":" + strconv.Itoa(n),
		}
		e.BindFrom = BindFrom(device, e.Options)
		entries = append(entries, e)
	}
	return entries, nil
}

// unescapeFstab undoes the octal escapes of a field; mount(8) keeps a backslash that begins none.
func unescapeFstab(s string) string {
	if u, err := unescapeMountPath(s); err == nil {
		return u
	}
	return s
}
