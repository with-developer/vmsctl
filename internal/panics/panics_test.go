package panics

import (
	"errors"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
)

const secret = "s3cret-of-the-host"

func site(work func()) (at string) {
	defer func() {
		if recover() != nil {
			at = Site()
		}
	}()
	work()
	return "no panic"
}

func says(what any)               { panic(what) }
func index(list []string, i int)  { _ = list[i] }
func deref(p *struct{ s string }) { _ = p.s }

func deep(n int, s string) {
	if n == 0 {
		panic(s)
	}
	deep(n-1, s)
}

// deepSort panics below n functions of the standard library and none of this package.
func deepSort(n int) {
	v := reflect.ValueOf(func() { panic(secret) })
	for range n {
		inner := v
		v = reflect.MakeFunc(v.Type(), func([]reflect.Value) []reflect.Value { return inner.Call(nil) })
	}
	v.Call(nil)
}

func TestSiteIsTheFunctionsAndLinesOnly(t *testing.T) {
	for _, tt := range []struct {
		name  string
		work  func()
		first string // the innermost function of vmsctl
	}{
		{"a string", func() { says(secret) }, "panics.says"},
		{"an error", func() { says(errors.New(secret)) }, "panics.says"},
		{"an index", func() { index([]string{secret}, 7) }, "panics.index"},
		{"a nil pointer", func() { deref(nil) }, "panics.deref"},
		{"in the standard library, called by a function of vmsctl", func() { _ = strings.Repeat(secret, -1) }, "panics.TestSiteIsTheFunctionsAndLinesOnly.func5"},
		{"a function that the standard library calls", func() {
			slices.SortFunc([]string{secret, secret}, func(a, _ string) int { says(a); return 0 })
		}, "panics.says"},
		{"after another one was recovered from", func() { site(func() { index(nil, 1) }); says(secret) }, "panics.says"},
		{"a deferred function that panics", func() { defer func() { says(recover()) }(); index([]string{secret}, 3) }, "panics.says"},
		{"deep", func() { deep(200, secret) }, "panics.deep"},
		{"deep in the standard library", func() { deepSort(300) }, "panics.deepSort.func1"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var sites []string
			for range 2 {
				sites = append(sites, site(tt.work))
			}
			at := sites[0]
			frame := regexp.MustCompile(`^panics\.[\w.()*]+ panics_test\.go:\d+$`)
			frames := strings.Split(at, ", ")
			if !strings.HasPrefix(at, tt.first+" ") || len(frames) > maxFrames || slices.ContainsFunc(frames, func(f string) bool { return !frame.MatchString(f) }) {
				t.Errorf("at %q, want functions of this package with their lines, first %s", at, tt.first)
			}
			if sites[1] != at {
				t.Errorf("at %q, then %q", at, sites[1])
			}
		})
	}
}

func TestThrough(t *testing.T) {
	through := func(work func()) (sorting, text bool) {
		defer func() {
			if recover() != nil {
				sorting, text = Through("slices"), Through("strings")
			}
		}()
		work()
		return false, false
	}
	list := []string{secret, secret}
	if s, x := through(func() { slices.SortFunc(list, func(a, _ string) int { says(a); return 0 }) }); !s || x {
		t.Errorf("in a function that slices calls: slices %v, strings %v", s, x)
	}
	slices.Sort(list)
	if s, x := through(func() { says(secret) }); s || x {
		t.Errorf("after slices returned: slices %v, strings %v", s, x)
	}
}

func TestBug(t *testing.T) {
	if got, want := Bug("a.b c.go:1"), "this is a bug of vmsctl, please report it (at a.b c.go:1)"; got != want {
		t.Errorf("%q, want %q", got, want)
	}
	if got, want := Bug(""), "this is a bug of vmsctl, please report it"; got != want {
		t.Errorf("%q, want %q", got, want)
	}
}
