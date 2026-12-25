package hostfs

import (
	"encoding/binary"
	"errors"
)

// ACL is what the access ACL (acl(5)) of a file says about writing it, for those that its mode does not speak for: with an
// ACL, the group bits of the mode are the mask, not what the group of the file can do. The mask is applied here.
type ACL struct {
	// OwningGroup is whether the group of the file can write.
	OwningGroup bool
	// Users and Groups are the entries of other users and groups, by their ID, with whether they can write. An entry of a user
	// decides for that user, whatever the groups can do.
	Users, Groups map[int64]bool
}

// aclReader is implemented by filesystems whose files can have an ACL. The files of a container image have none: the
// programs that write layers leave them out.
type aclReader interface {
	readACL(name string) (*ACL, error)
}

// ReadACL returns the access ACL of name, following symbolic links, or nil when it has none. Like the mode, it is
// metadata: the denylist is about contents.
func ReadACL(fsys FS, name string) (*ACL, error) {
	if r, ok := fsys.(aclReader); ok {
		return r.readACL(name)
	}
	return nil, nil
}

// The tags of the entries of an ACL, and the bit of writing (linux/posix_acl.h).
const (
	aclUser     = 0x02
	aclGroupObj = 0x04
	aclGroup    = 0x08
	aclMask     = 0x10
	aclWrite    = 2
)

// parseACL reads the attribute system.posix_acl_access (linux/posix_acl_xattr.h): a version, then entries of a tag,
// permissions and an ID. An ID can be there twice, as the owner of the file writes the attribute: one that lets write counts.
func parseACL(data []byte) (*ACL, error) {
	const header, entry, version = 4, 8, 2
	if len(data) < header || (len(data)-header)%entry != 0 || binary.LittleEndian.Uint32(data) != version {
		return nil, errors.New("an ACL in an unknown format")
	}
	a := &ACL{Users: map[int64]bool{}, Groups: map[int64]bool{}}
	masked := true // whether the mask lets write
	for e := data[header:]; len(e) > 0; e = e[entry:] {
		write := binary.LittleEndian.Uint16(e[2:])&aclWrite != 0
		id := int64(binary.LittleEndian.Uint32(e[4:]))
		switch binary.LittleEndian.Uint16(e) {
		case aclUser:
			a.Users[id] = a.Users[id] || write
		case aclGroupObj:
			a.OwningGroup = write
		case aclGroup:
			a.Groups[id] = a.Groups[id] || write
		case aclMask:
			masked = write
		}
	}
	if !masked {
		a.OwningGroup = false
		for id := range a.Users {
			a.Users[id] = false
		}
		for id := range a.Groups {
			a.Groups[id] = false
		}
	}
	return a, nil
}
