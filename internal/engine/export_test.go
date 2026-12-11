package engine

import (
	"context"
	"slices"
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
