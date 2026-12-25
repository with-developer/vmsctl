package engine

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/with-developer/vmsctl/internal/hostfs"
	"github.com/with-developer/vmsctl/internal/panics"
)

// Access says what a collector observes (ADR 0006 §2).
type Access string

// Collector access kinds.
const (
	// AccessFilesystem collectors only read files, so they work on a mounted root.
	AccessFilesystem Access = "filesystem"
	// AccessLive collectors observe the running system (/proc, sockets,
	// commands) and are unavailable when scanning a mounted root.
	AccessLive Access = "live"
)

// Collector gathers the facts of one CEL variable.
type Collector interface {
	// Name is the variable rules use, e.g. "sshd".
	Name() string
	// Version is bumped when the facts' meaning changes.
	Version() int
	// Access says whether the collector needs a live host.
	Access() Access
	// Type is the Go struct type of the facts (not a pointer).
	Type() reflect.Type
	// Collect returns a pointer to a value of Type. It must honor ctx.
	Collect(ctx context.Context, h *hostfs.Host) (Facts, error)
}

// Facts is what a collector returns.
type Facts struct {
	// Value is a pointer to a struct of the collector's Type.
	Value any
	// Complete is false when the collector could not see everything (an
	// unreadable directory, a walk limit); Skipped says what was missed.
	Complete bool
	Skipped  []string
	// Unknown lists fields (json names, dot-separated; a key of a map field is
	// the rest of the path, dots and all) whose values could not be
	// determined, while the rest is complete: rules reading them cannot
	// decide. An expression that reads the whole map of an unknown key (in,
	// size(), exists()) cannot decide either; one that indexes another key,
	// or asks for it with has(), can. Skipped says why.
	Unknown []string
	// Partial lists fields that hold only part of what exists (a list cut
	// short by a walk limit), while the rest is complete: like an incomplete
	// collector, but only for these fields. What they hold can fail a
	// check; it can never make one pass. Skipped says why.
	Partial []string
	// Absent says why a value that the facts do not have is not known, and
	// what to do about it, for the reason of a check that needs one. It decides
	// nothing.
	Absent string
	// Notes say what the facts leave out by design: they decide nothing, and are a line of the evidence of a check that passes, or that a
	// person decides, when it reads one of the fields.
	Notes []Note
}

// Note is a remark about fields (json names) of the facts. Of several notes with one key, a check has the first.
type Note struct {
	Fields    []string
	Key, Text string // of the evidence
}

// timeoutCollector is a collector that needs longer than the scan's
// collector timeout, such as a filesystem walk.
type timeoutCollector interface {
	Timeout() time.Duration
}

// collected is the outcome of one collector run.
type collected struct {
	run   CollectorRun
	facts Facts
	err   error // set when the collector failed or is unavailable
}

// ok reports whether facts are available (possibly incomplete).
func (c *collected) ok() bool { return c.err == nil }

// errCollectorUnavailable marks live collectors on a mounted root.
var errCollectorUnavailable = errors.New("needs a live host; not available when scanning a mounted root")

const (
	// defaultCollectorTimeout bounds each collector (ADR 0006 §12).
	defaultCollectorTimeout = 30 * time.Second
	// collectorGrace is how long a collector that honors its context has,
	// after the timeout, to return what it observed.
	collectorGrace = time.Second
)

// panickedError is the error of a collector that panicked. It says where (panics.Site), not what the panic said, which can hold a value
// of the host (ADR 0026).
type panickedError struct{ collector, at string }

func (e panickedError) Error() string {
	return fmt.Sprintf("the %s collector panicked: %s", e.collector, panics.Bug(e.at))
}

// isPanic reports whether err is of a collector that panicked.
func isPanic(err error) bool {
	_, ok := errors.AsType[panickedError](err)
	return ok
}

// runCollector runs c once, converting panics, timeouts and wrong result
// types into errors.
func runCollector(ctx context.Context, c Collector, h *hostfs.Host, timeout time.Duration) *collected {
	out := &collected{run: CollectorRun{Name: c.Name(), Version: c.Version(), Access: c.Access()}}
	if c.Access() == AccessLive && !h.Live {
		out.err = errCollectorUnavailable
		out.run.Status = "unavailable"
		out.run.Error = out.err.Error()
		return out
	}
	if tc, ok := c.(timeoutCollector); ok {
		timeout = max(timeout, tc.Timeout())
	}
	start := time.Now()
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	type result struct {
		facts Facts
		err   error
	}
	done := make(chan result, 1)
	go func() {
		defer func() {
			if recover() != nil {
				done <- result{err: panickedError{c.Name(), panics.Site()}}
			}
		}()
		f, err := c.Collect(ctx, h)
		done <- result{f, err}
	}()

	var r result
	select {
	case r = <-done:
	case <-ctx.Done():
		select {
		case r = <-done:
		case <-time.After(collectorGrace):
			r.err = ctx.Err()
		}
	}
	out.run.DurationMs = time.Since(start).Milliseconds()
	// A collector that saw its time run out and still returned complete facts may
	// have stopped early: the facts cannot be trusted to be everything.
	if r.err == nil && ctx.Err() != nil && r.facts.Complete && len(r.facts.Partial) == 0 && len(r.facts.Unknown) == 0 {
		r.facts.Complete = false
		r.facts.Skipped = append(r.facts.Skipped, "the collector's time ran out")
	}
	switch {
	case r.err != nil && ctx.Err() != nil && !isPanic(r.err):
		r.err = fmt.Errorf("collector did not finish: %w", r.err)
	case r.err != nil:
	case !isFacts(r.facts.Value, c.Type()):
		r.err = fmt.Errorf("collector returned %T, want *%s", r.facts.Value, c.Type())
	default:
		named := slices.Concat(r.facts.Unknown, r.facts.Partial)
		for _, n := range r.facts.Notes {
			named = append(named, n.Fields...)
		}
		for _, f := range named {
			if !hasField(c.Type(), f) {
				r.err = fmt.Errorf("collector marked %q unknown or partial, or has a note about it, which is not a field of %s", f, c.Type())
			}
		}
	}
	if r.err != nil {
		out.err = r.err
		out.run.Status = "error"
		out.run.Error = r.err.Error()
		return out
	}
	out.facts = r.facts
	out.run.Status = "ok"
	out.run.Complete = r.facts.Complete && len(r.facts.Unknown) == 0 && len(r.facts.Partial) == 0
	out.run.Skipped = r.facts.Skipped
	return out
}

func isFacts(v any, t reflect.Type) bool {
	rv := reflect.ValueOf(v)
	return rv.IsValid() && rv.Kind() == reflect.Pointer && !rv.IsNil() && rv.Elem().Type() == t
}

// hasField reports whether the dot-separated json field path names a field
// of the struct type t.
func hasField(t reflect.Type, path string) bool {
	_, ok := fieldQualifiers(t, path)
	return ok
}

// fieldQualifiers splits the dot-separated json field path of the struct type
// t into the names of its fields. A key of a map field is the rest of the
// path, dots and all, so that a key with dots (sysctl.params.kernel.kptr_restrict)
// can be named.
func fieldQualifiers(t reflect.Type, path string) ([]string, bool) {
	var quals []string
	for rest := path; ; {
		if t.Kind() == reflect.Map && t.Key().Kind() == reflect.String {
			// A key of a map field, such as pam.effective.su_wheel. A path that goes on past the key into a field
			// of the element (effective.su_wheel.value) would be read as a key with a dot, which no check reads:
			// it is refused rather than left to match nothing.
			if i := strings.LastIndex(rest, "."); i >= 0 && jsonField(t.Elem(), rest[i+1:]) {
				return nil, false
			}
			return append(quals, rest), rest != ""
		}
		if t.Kind() != reflect.Struct {
			return nil, false
		}
		name, more, cont := strings.Cut(rest, ".")
		f, found := structField(t, name)
		if !found {
			return nil, false
		}
		t = f.Type
		quals = append(quals, name)
		if !cont {
			return quals, true
		}
		rest = more
	}
}

// structField is the exported field of the struct type t with this json name.
func structField(t reflect.Type, name string) (reflect.StructField, bool) {
	for i := range t.NumField() {
		if f := t.Field(i); f.IsExported() && f.Tag.Get("json") == name {
			return f, true
		}
	}
	return reflect.StructField{}, false
}

// jsonField reports whether t is a struct with a field of this json name.
func jsonField(t reflect.Type, name string) bool {
	if t.Kind() != reflect.Struct {
		return false
	}
	_, ok := structField(t, name)
	return ok
}
