// Package panics says where a panic was, without what it said: that can hold a value of the host, or a token (ADR 0026).
package panics

import (
	"fmt"
	"path"
	"runtime"
	"strings"
)

// maxFrames is how many functions Site names: the one that panicked and how it was reached. The reason of a check is cut at 1,000 bytes.
const maxFrames = 5

// Site says where the panic was that the calling deferred function recovers from, as the innermost functions of vmsctl on the stack
// with their files and lines, the innermost first. These are of the program: unlike debug.Stack, it has no arguments, so nothing in it
// comes from the data. It is empty when no function of vmsctl is on the stack.
func Site() string {
	var at []string
	walk(func(f runtime.Frame) bool {
		if name, ok := strings.CutPrefix(f.Function, "github.com/with-developer/vmsctl/internal/"); ok {
			at = append(at, fmt.Sprintf("%s %s:%d", name, path.Base(f.File), f.Line))
		}
		return len(at) < maxFrames
	})
	return strings.Join(at, ", ")
}

// Through reports whether the panic that the calling deferred function recovers from passed through a function of the package.
func Through(pkg string) bool {
	found := false
	walk(func(f runtime.Frame) bool {
		found = strings.HasPrefix(f.Function, pkg+".")
		return !found
	})
	return found
}

// walk calls visit for the functions that were running when the panic came, the innermost first, until it returns false.
func walk(visit func(runtime.Frame) bool) {
	pcs := make([]uintptr, 128)
	n := runtime.Callers(1, pcs)
	for n == len(pcs) { // the stack is deeper
		pcs = make([]uintptr, 2*len(pcs))
		n = runtime.Callers(1, pcs)
	}
	frames := runtime.CallersFrames(pcs[:n])
	panicking := false // past the deferred function and what it called
	for {
		f, more := frames.Next()
		if panicking && !visit(f) || !more {
			return
		}
		panicking = panicking || f.Function == "runtime.gopanic"
	}
}

// Bug is what an error says of a panic at a Site.
func Bug(at string) string {
	const report = "this is a bug of vmsctl, please report it"
	if at == "" {
		return report
	}
	return report + " (at " + at + ")"
}
