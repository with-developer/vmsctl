package hostfs

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"strings"
)

// GroupShadow is the non-secret part of one /etc/gshadow line: who can get into the group besides those that /etc/group names. The
// password itself never leaves this package.
type GroupShadow struct {
	Name string
	// Accounts are the administrators, who can add themselves (gpasswd), and the members, whom newgrp lets in.
	Accounts []string
	// Unnamed is true when the lists have something that is not the name of an account of the host. It is not repeated: in a
	// malformed line it can be a hash.
	Unnamed bool
	// Password is true when anyone who knows it can get into the group with newgrp.
	Password bool
}

// ReadGroupShadow parses /etc/gshadow and returns only non-secret fields. The file is otherwise on the denylist. isGroup and isAccount
// tell the names of the host: a line of another group is left out, and no error has any of the text.
func ReadGroupShadow(fsys FS, isGroup, isAccount func(name string) bool) ([]GroupShadow, error) {
	const file = "/etc/gshadow"
	sr, ok := fsys.(sensitiveReader)
	if !ok {
		return nil, &fs.PathError{Op: "read", Path: file, Err: errors.ErrUnsupported}
	}
	data, err := sr.readSensitive(file)
	if err != nil {
		return nil, err
	}
	defer clear(data)
	var groups []GroupShadow
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 0, 64<<10), MaxReadSize)
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimSpace(sc.Text())
		if line == "" || line[0] == '#' {
			continue
		}
		f := strings.Split(line, ":")
		if len(f) < 2 {
			return nil, fmt.Errorf("%s:%d: malformed entry", file, n)
		}
		if !isGroup(f[0]) {
			continue
		}
		state, _ := classifyHash(f[1])
		g := GroupShadow{Name: f[0], Password: state == "set"}
		for _, list := range f[2:] {
			for name := range strings.SplitSeq(list, ",") {
				switch name = strings.TrimSpace(name); {
				case name == "":
				case isAccount(name):
					g.Accounts = append(g.Accounts, name)
				default:
					g.Unnamed = true
				}
			}
		}
		groups = append(groups, g)
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("%s: %w", file, err)
	}
	return groups, nil
}
