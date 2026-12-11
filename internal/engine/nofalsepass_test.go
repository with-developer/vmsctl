package engine_test

import (
	"context"
	"testing"

	"github.com/with-developer/vmsctl/internal/collect"
	"github.com/with-developer/vmsctl/internal/engine"
	"github.com/with-developer/vmsctl/profiles"
	"github.com/with-developer/vmsctl/rules"
)

// No built-in check passes on facts it could not read (CLAUDE.md, "No false PASS"; ADR 0006): run with every collector it reads
// unavailable, or only partly read, a check is anything but PASS. The checks' own tests cover such cases one by one; this covers
// every check at once, whatever its author tested.
func TestNoBuiltinCheckPassesWithoutItsFacts(t *testing.T) {
	content, err := engine.Load(rules.FS, profiles.FS)
	if err != nil {
		t.Fatal(err)
	}
	e, err := engine.New(content, collect.All()...)
	if err != nil {
		t.Fatal(err)
	}
	ran := 0
	for _, id := range e.CheckIDs() {
		for _, incomplete := range []bool{false, true} {
			got, detail, ok, err := e.StatusWithoutFacts(context.Background(), id, incomplete)
			if !ok {
				continue
			}
			ran++
			if err != nil {
				t.Errorf("%s (incomplete %v): %v", id, incomplete, err)
				continue
			}
			if got == engine.StatusPass {
				t.Errorf("%s passes with its collectors %s: %s", id, map[bool]string{false: "unavailable", true: "incomplete"}[incomplete], detail)
			}
		}
	}
	// every check that is not a file check, both ways: the sweep is not empty
	if checks := len(e.CheckIDs()); ran < checks {
		t.Errorf("ran %d cases for %d checks", ran, checks)
	}
	t.Logf("%d cases over %d checks", ran, len(e.CheckIDs()))
}

// No built-in file check passes when it cannot read the directories of its paths: it cannot tell what is there from nothing.
func TestNoFileCheckPassesWithUnreadableDirectories(t *testing.T) {
	content, err := engine.Load(rules.FS, profiles.FS)
	if err != nil {
		t.Fatal(err)
	}
	e, err := engine.New(content, collect.All()...)
	if err != nil {
		t.Fatal(err)
	}
	ran := 0
	for _, id := range e.CheckIDs() {
		got, detail, ok, err := e.StatusWithUnreadableDirs(context.Background(), id)
		if !ok {
			continue
		}
		ran++
		if err != nil {
			t.Errorf("%s: %v", id, err)
			continue
		}
		if got == engine.StatusPass {
			t.Errorf("%s passes with the directories of its paths unreadable: %s", id, detail)
		}
	}
	if ran == 0 {
		t.Error("no file check ran")
	}
	t.Logf("%d file checks", ran)
}
