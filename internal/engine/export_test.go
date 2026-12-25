package engine

import (
	"context"
	"path"
	"slices"
	"strings"
)

// StatusWithoutFacts runs a check as a rule test does, with every collector it reads unavailable (or, with incomplete, every one of
// them read only in part, with nothing in its facts): for a test of all the built-in checks at once. ok is false for a file check,
// whose files are read by the file collector: no file there is a host without the files, not facts that could not be read.
func (e *Engine) StatusWithoutFacts(ctx context.Context, id string, incomplete bool) (status Status, detail string, ok bool, err error) {
	cc := e.compiled[id]
	if cc.check.File != nil {
		return "", "", false, nil
	}
	tc := TestCase{Name: "every collector " + map[bool]string{false: "unavailable", true: "incomplete"}[incomplete]}
	reads := append([]string{}, cc.vars...)
	if len(cc.check.Platforms) > 0 && !slices.Contains(reads, "os") {
		reads = append(reads, "os")
	}
	if incomplete {
		tc.Input, tc.Incomplete, tc.Facts = "incomplete", reads, map[string]any{}
		for _, name := range reads {
			tc.Facts[name] = map[string]any{}
		}
	} else {
		tc.Input, tc.Unavailable = "unavailable", reads
	}
	status, detail, err = e.runCase(ctx, cc, tc)
	return status, detail, true, err
}

// CheckIDs are the IDs of the compiled checks.
func (e *Engine) CheckIDs() []string { return sortedKeys(e.compiled) }

// StatusWithUnreadableDirs runs a file check with the directory of each of its paths unreadable (the directory's own metadata
// visible, as on Linux): what it looks at can neither be listed nor told missing. ok is false for any other check.
func (e *Engine) StatusWithUnreadableDirs(ctx context.Context, id string) (status Status, detail string, ok bool, err error) {
	cc := e.compiled[id]
	if cc.check.File == nil {
		return "", "", false, nil
	}
	tc := TestCase{Name: "every directory unreadable", Input: "unavailable", Files: map[string]TestFile{}}
	if len(cc.check.File.refs()) > 0 { // the paths of a test that passes
		tc.Params = cc.check.Tests[slices.IndexFunc(cc.check.Tests, func(t TestCase) bool { return t.Want == StatusPass })].Params
	}
	spec, err := cc.check.File.withParams(effectiveParams(cc.check, tc.Params))
	if err != nil {
		return "", "", true, err
	}
	for _, p := range spec.Paths {
		dir := path.Dir(p)
		for strings.ContainsAny(dir, "*?[") {
			dir = path.Dir(dir)
		}
		tc.Files[dir] = TestFile{Type: "dir", Mode: "0755", Error: "permission"}
	}
	for _, name := range cc.vars {
		if name != "os" && name != "target" {
			tc.Unavailable = append(tc.Unavailable, name)
		}
	}
	status, detail, err = e.runCase(ctx, cc, tc)
	return status, detail, true, err
}

// FailingCases runs the rule tests that want an expect check to fail, and calls f with the result that a scan would have.
func (e *Engine) FailingCases(ctx context.Context, f func(id, name string, c CheckResult)) error {
	for _, id := range sortedKeys(e.compiled) {
		cc := e.compiled[id]
		for _, tc := range cc.check.Tests {
			if cc.expect == nil || tc.Want != StatusFail {
				continue
			}
			o, err := e.evalCase(ctx, cc, tc)
			if err != nil {
				return err
			}
			f(id, tc.Name, *e.checkResult(&instance{ref: id, cc: cc}, o))
		}
	}
	return nil
}

// Decisive reports whether the value decided the result of its check.
func (e Evidence) Decisive() bool { return e.weight > 0 }
