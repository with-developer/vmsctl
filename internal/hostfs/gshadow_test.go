package hostfs

import (
	"fmt"
	"io/fs"
	"strings"
	"testing"
)

func readGroupShadow(content string) ([]GroupShadow, error) {
	names := map[string]bool{"alice": true, "bob": true}
	return ReadGroupShadow(NewMemFS().AddFile("/etc/gshadow", content, 0o640, 0, 42),
		func(name string) bool { return strings.HasPrefix(name, "g") }, func(name string) bool { return names[name] })
}

func TestReadGroupShadow(t *testing.T) {
	const hash = "$6$saltsalt$PLANTEDabcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOP"
	got, err := readGroupShadow("g1:!::\n g2:*:alice:bob, alice\n\n# g3:" + hash + "::\ng4:" + hash + "::\ng5:!" + hash + "::\ng6:::\ng7:!!\n" +
		"g8:" + hash + "\ng9:!::left\ng10::" + hash + ":" + hash + "\nPLANTED:" + hash + ":alice:bob\ng11:PLANTEDabcDE:alice:bob:" + hash + "\n")
	if err != nil {
		t.Fatal(err)
	}
	var lines []string
	for _, g := range got {
		lines = append(lines, fmt.Sprintf("%+v", g))
	}
	want := []string{
		"{Name:g1 Accounts:[] Unnamed:false Password:false}",
		"{Name:g2 Accounts:[alice bob alice] Unnamed:false Password:false}",
		"{Name:g4 Accounts:[] Unnamed:false Password:true}",
		"{Name:g5 Accounts:[] Unnamed:false Password:false}",
		"{Name:g6 Accounts:[] Unnamed:false Password:false}", // newgrp lets no one in without a password
		"{Name:g7 Accounts:[] Unnamed:false Password:false}",
		"{Name:g8 Accounts:[] Unnamed:false Password:true}",
		"{Name:g9 Accounts:[] Unnamed:true Password:false}",
		"{Name:g10 Accounts:[] Unnamed:true Password:false}",
		"{Name:g11 Accounts:[alice bob] Unnamed:true Password:false}",
	}
	if !equal(lines, want) {
		t.Errorf("groups:\n%s\nwant:\n%s", strings.Join(lines, "\n"), strings.Join(want, "\n"))
	}
	if s := strings.Join(lines, ""); strings.Contains(s, "PLANTED") || strings.Contains(s, "$") {
		t.Errorf("a secret is in the groups: %s", s)
	}
}

func TestReadGroupShadowErrors(t *testing.T) {
	for _, content := range []string{"g1:!::\nPLANTED\n", "g1:" + strings.Repeat("PLANTED", MaxReadSize/7) + "\n"} {
		groups, err := readGroupShadow(content)
		if err == nil || groups != nil || strings.Contains(err.Error(), "PLANTED") {
			t.Errorf("groups %v, err %.200v: want an error that does not echo the line", groups, err)
		}
	}
	name := func(string) bool { return true }
	_, err := ReadGroupShadow(NewMemFS(), name, name)
	checkErr(t, err, fs.ErrNotExist)
	m := NewMemFS().AddFile("/etc/gshadow", "g:!::\n", 0o640, 0, 0)
	if _, err := m.ReadFile("/etc/gshadow"); !isDenied(err) {
		t.Errorf("ReadFile = %v, want ErrDenied", err)
	}
	_, err = ReadGroupShadow(m.SetError("/etc/gshadow", fs.ErrPermission), name, name)
	checkErr(t, err, fs.ErrPermission)
}
