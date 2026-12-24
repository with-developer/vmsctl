package collect

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/with-developer/vmsctl/internal/hostfs"
)

// Of some parameters of net.ipv4.conf the kernel combines what "all" and the interface hold (the IN_DEV_ macros of
// include/linux/inetdevice.h, Documentation/networking/ip-sysctl.rst), so "all" alone does not say what an interface does.
// Those where an interface can be weaker than "all" are the redirects: send_redirects is on when either is, and so is
// accept_redirects while the interface does not forward (while it does, only when both are). "default" does not reach an
// interface that has an address already. Of the other parameters that checks read, "all" does decide: accept_source_route
// needs both, rp_filter is the higher of the two, and log_martians is on when either is.

const (
	sysctlConfDir   = "net/ipv4/conf/" // below /proc/sys, a directory for each interface, "all" and "default"
	acceptRedirects = "accept_redirects"
	sendRedirects   = "send_redirects"

	// maxSysctlInterfaces bounds the interfaces of a running host that are looked at: one with more has not been seen whole.
	maxSysctlInterfaces = 4096
)

// sysctlRedirectFields are the fields of Sysctl for the parameters of an interface.
var sysctlRedirectFields = map[string]string{
	acceptRedirects: "interfaces_accepting_redirects",
	sendRedirects:   "interfaces_sending_redirects",
}

// notAnInterface reports whether a name of net.ipv4.conf is not one of an interface to look at: "all" and "default" are
// parameters of their own, and no packet of a network arrives on the loopback interface, which keeps the kernel's
// default of 1 on most hosts since it has its address before any file is applied.
func notAnInterface(name string) bool { return name == "all" || name == "default" || name == "lo" }

// redirectValue reads a value as the kernel does: the number at its start, 0 being off. It refuses anything else.
func redirectValue(value string) (on, number bool) {
	f := strings.Fields(value)
	if len(f) == 0 {
		return false, false
	}
	n, err := strconv.ParseInt(f[0], 0, 64)
	return n != 0, err == nil
}

// redirectOff reports whether a value is a number that turns the parameter off.
func redirectOff(value string) bool {
	on, number := redirectValue(value)
	return number && !on
}

// hasRedirects reports whether the list of a field has an interface. A check that wants none can then decide, whatever is not
// known of the others.
func (s *Sysctl) hasRedirects(field string) bool {
	switch field {
	case sysctlRedirectFields[acceptRedirects]:
		return len(s.InterfacesAcceptingRedirects) > 0
	case sysctlRedirectFields[sendRedirects]:
		return len(s.InterfacesSendingRedirects) > 0
	}
	return false
}

// liveRedirects sets the interfaces of the running host that accept or send redirects, as the kernel decides it.
// It returns the fields that are empty but may lack one, and why.
func (s *Sysctl) liveRedirects(ctx context.Context, fsys hostfs.FS) (partial, skipped []string) {
	const dir = "/proc/sys/" + sysctlConfDir
	fail := func(err error, params ...string) {
		more := false
		for _, p := range params {
			if f := sysctlRedirectFields[p]; !slices.Contains(partial, f) {
				partial = append(partial, f)
				more = true
			}
		}
		if more { // one reason is enough: thousands of interfaces may have the same
			skipped = append(skipped, err.Error())
		}
	}
	// on reads whether a parameter is on, and the file it is read from.
	on := func(name, param string) (bool, string, error) {
		file := dir + name + "/" + param
		data, err := fsys.ReadFile(file)
		if err != nil {
			return false, file, err
		}
		on, number := redirectValue(string(data))
		if !number {
			return false, file, fmt.Errorf("%s: not a number", file)
		}
		return on, file, nil
	}
	// decide adds the interface to the list of the parameter when the kernel has it on there.
	decide := func(name, param string) error {
		all, allFile, err := on("all", param)
		if err != nil {
			return err
		}
		own, file, err := on(name, param)
		if err != nil {
			return err
		}
		both := false // whether both must be on
		if param == acceptRedirects {
			if both, _, err = on(name, "forwarding"); err != nil {
				return err
			}
		}
		if !own {
			file = allFile
		}
		if own && all || !both && (own || all) {
			s.addRedirects(name, param, file)
		}
		return nil
	}

	// An interface that is renamed while they are read is gone under its old name: the list is read again for the new one.
	const lists = 3
	seen := map[string]bool{}
	for range lists {
		entries, err := fsys.ReadDir(strings.TrimSuffix(dir, "/"))
		if err != nil {
			fail(fmt.Errorf("the network interfaces: %w", err), acceptRedirects, sendRedirects)
			break
		}
		gone := false
		for _, e := range entries {
			name := e.Name()
			if !e.IsDir() || notAnInterface(name) || seen[name] {
				continue
			}
			if err := ctx.Err(); err != nil {
				fail(fmt.Errorf("the network interfaces: %w", err), acceptRedirects, sendRedirects)
				return partial, skipped
			}
			if len(seen) == maxSysctlInterfaces {
				fail(fmt.Errorf("%s: only the first %d interfaces were looked at", dir, maxSysctlInterfaces), acceptRedirects, sendRedirects)
				return slices.DeleteFunc(partial, s.hasRedirects), skipped
			}
			seen[name] = true
			for _, param := range []string{acceptRedirects, sendRedirects} {
				err := decide(name, param)
				if err == nil {
					continue
				}
				if _, statErr := fsys.Lstat(dir + name); hostfs.IsMissing(statErr) {
					gone = true
					break
				}
				fail(err, param)
			}
		}
		if !gone {
			return slices.DeleteFunc(partial, s.hasRedirects), skipped
		}
	}
	if len(skipped) == 0 {
		fail(fmt.Errorf("%s: interfaces came and went while they were read", dir), acceptRedirects, sendRedirects)
	}
	return slices.DeleteFunc(partial, s.hasRedirects), skipped
}

// interfaceAt is an interface with where the value that decides comes from.
func interfaceAt(name, source string) string { return name + " (" + source + ")" }

// addRedirects adds an interface that a line of a file turns the parameter on for.
func (s *Sysctl) addRedirects(iface, param, source string) {
	if param == acceptRedirects {
		s.InterfacesAcceptingRedirects = append(s.InterfacesAcceptingRedirects, interfaceAt(iface, source))
	} else {
		s.InterfacesSendingRedirects = append(s.InterfacesSendingRedirects, interfaceAt(iface, source))
	}
}

// anyInterface stands for the interfaces that no line names, in the key of what a wildcard sets for them.
const anyInterface = "*"

// interfaceKey is the key of an interface's parameter, as sysctl(8) spells it: a dot in the name is a slash.
func interfaceKey(iface, param string) string {
	return strings.ReplaceAll(sysctlConfDir, "/", ".") + strings.ReplaceAll(iface, ".", "/") + "." + param
}

// interfaceOfKey takes a key of interfaceKey apart; ok is false for any other key.
func interfaceOfKey(key string) (iface, param string, ok bool) {
	rest, ok := strings.CutPrefix(key, strings.ReplaceAll(sysctlConfDir, "/", "."))
	if !ok {
		return "", "", false
	}
	iface, param, ok = strings.Cut(rest, ".")
	if _, known := sysctlRedirectFields[param]; !ok || !known || notAnInterface(iface) {
		return "", "", false
	}
	return strings.ReplaceAll(iface, "/", "."), param, true
}

// interfaceOfPath is the key of the interface's parameter at a path below /proc/sys that has no wildcard, if it is one.
func interfaceOfPath(name string) (key string, ok bool) {
	rest, ok := strings.CutPrefix(name, sysctlConfDir)
	if !ok {
		return "", false
	}
	iface, param, ok := strings.Cut(rest, "/")
	if _, known := sysctlRedirectFields[param]; !ok || !known || notAnInterface(iface) {
		return "", false
	}
	return interfaceKey(iface, param), true
}

// reachesInterfaces reports whether a wildcard may set the parameter of an interface that is not known here. It goes by
// what is before the first and after the last special character, so it can say yes to a pattern that matches nothing: what
// such a line sets is then in doubt, never taken for off.
func reachesInterfaces(pattern, param string) bool {
	const special = `*?[]{},\`
	first, last := strings.IndexAny(pattern, special), strings.LastIndexAny(pattern, special)
	if first < 0 {
		return false
	}
	head, tail := pattern[:first], pattern[last+1:]
	if !strings.ContainsAny(pattern, `[{\`) && strings.Count(pattern, "/") != strings.Count(sysctlConfDir, "/")+1 {
		return false
	}
	if end := "/" + param; !strings.HasSuffix(end, tail) && !strings.HasSuffix(tail, end) {
		return false
	}
	rest, ok := strings.CutPrefix(head, sysctlConfDir)
	if !ok {
		return strings.HasPrefix(sysctlConfDir, head)
	}
	if names, ok := strings.CutPrefix(pattern[len(sysctlConfDir):], "{"); ok {
		// {all,default}: names of their own only
		names, after, _ := strings.Cut(names, "}")
		return !strings.HasPrefix(after, "/") || slices.ContainsFunc(strings.Split(names, ","), func(n string) bool { return !notAnInterface(n) })
	}
	iface, _, whole := strings.Cut(rest, "/")
	return !whole || !notAnInterface(iface)
}

// interfaceKeys are the keys of the interfaces in the states, in order, that some line turns on: for the others it does
// not matter which line is the last, or whether a tool applies it.
func interfaceKeys(states ...map[string]sysctlState) []string {
	keys := map[string]bool{}
	for _, m := range states {
		for key, st := range m {
			if _, _, ok := interfaceOfKey(key); ok && st.on != "" {
				keys[key] = true
			}
		}
	}
	return slices.Sorted(maps.Keys(keys))
}
