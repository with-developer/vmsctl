package hostfs

import (
	"encoding/binary"
	"reflect"
	"testing"
)

type aclTestEntry struct {
	tag, perm uint16
	id        uint32
}

const aclNoID = 0xffffffff

// aclBytes is the attribute as the kernel gives it.
func aclBytes(entries ...aclTestEntry) []byte {
	b := binary.LittleEndian.AppendUint32(nil, 2)
	for _, e := range entries {
		b = binary.LittleEndian.AppendUint16(b, e.tag)
		b = binary.LittleEndian.AppendUint16(b, e.perm)
		b = binary.LittleEndian.AppendUint32(b, e.id)
	}
	return b
}

func TestParseACL(t *testing.T) {
	owner, other := aclTestEntry{1, 7, aclNoID}, aclTestEntry{0x20, 0, aclNoID}
	none := map[int64]bool{}
	for _, tt := range []struct {
		name string
		data []byte
		want *ACL
	}{
		{"setfacl -m u:1001:rwx on a directory with the mode 0750", aclBytes(owner, aclTestEntry{aclUser, 7, 1001}, aclTestEntry{aclGroupObj, 5, aclNoID}, aclTestEntry{aclMask, 7, aclNoID}, other),
			&ACL{Users: map[int64]bool{1001: true}, Groups: none}},
		{"a mask that takes the writing away", aclBytes(owner, aclTestEntry{aclUser, 7, 1001}, aclTestEntry{aclGroupObj, 7, aclNoID}, aclTestEntry{aclGroup, 7, 30}, aclTestEntry{aclMask, 5, aclNoID}, other),
			&ACL{Users: map[int64]bool{1001: false}, Groups: map[int64]bool{30: false}}},
		{"groups", aclBytes(owner, aclTestEntry{aclGroupObj, 7, aclNoID}, aclTestEntry{aclGroup, 6, 30}, aclTestEntry{aclGroup, 5, 31}, aclTestEntry{aclMask, 7, aclNoID}, other),
			&ACL{OwningGroup: true, Users: none, Groups: map[int64]bool{30: true, 31: false}}},
		// setfacl refuses to write an ID twice, setxattr does not: the kernel takes the first entry of a user, and any of a group
		{"an ID twice", aclBytes(owner, aclTestEntry{aclUser, 6, 1001}, aclTestEntry{aclUser, 4, 1001}, aclTestEntry{aclGroupObj, 4, aclNoID},
			aclTestEntry{aclGroup, 6, 30}, aclTestEntry{aclGroup, 4, 30}, aclTestEntry{aclGroup, 4, 31}, aclTestEntry{aclGroup, 6, 31}, aclTestEntry{aclMask, 6, aclNoID}, other),
			&ACL{Users: map[int64]bool{1001: true}, Groups: map[int64]bool{30: true, 31: true}}},
		{"no mask", aclBytes(owner, aclTestEntry{aclGroupObj, 7, aclNoID}, other), &ACL{OwningGroup: true, Users: none, Groups: none}},
		{"empty", nil, nil},
		{"cut short", aclBytes(owner)[:9], nil},
		{"another version", append([]byte{3, 0, 0, 0}, aclBytes(owner)[4:]...), nil},
	} {
		got, err := parseACL(tt.data)
		if (err != nil) != (tt.want == nil) || !reflect.DeepEqual(got, tt.want) {
			t.Errorf("%s: %+v (%v), want %+v", tt.name, got, err, tt.want)
		}
	}
}
