package collect

import (
	"context"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/with-developer/vmsctl/internal/hostfs"
)

// Of the parameters of net.ipv4.conf the kernel combines what "all" and the interface hold (the IN_DEV_ macros of
// include/linux/inetdevice.h, Documentation/networking/ip-sysctl.rst), so "all" alone does not always say what an interface
// does. send_redirects is on when either is, and so is accept_redirects while the interface does not forward (while it does,
// only when both are). rp_filter is the higher of the two, log_martians is on when either is, and accept_source_route when
// both are. "default" is what an interface starts with: it does not reach one that has an address already.

const (
	sysctlConfDir     = "net/ipv4/conf/" // below /proc/sys, a directory for each interface, "all" and "default"
	acceptRedirects   = "accept_redirects"
	sendRedirects     = "send_redirects"
	rpFilter          = "rp_filter"
	logMartians       = "log_martians"
	acceptSourceRoute = "accept_source_route"

	// maxSysctlInterfaces bounds the interfaces of a running host that are looked at: one with more has not been seen whole.
	maxSysctlInterfaces = 4096
)

// redirectParams are the parameters that are only right when "all" and the interface are.
var redirectParams = []string{acceptRedirects, sendRedirects}

// eitherParams are the parameters that are right for an interface when either "all" or the interface has them right
// (rightValue): with a right "all" the interfaces do not matter.
var eitherParams = []string{rpFilter, logMartians, acceptSourceRoute}

// rightValue reports whether a value of one of eitherParams is the wanted one: rp_filter and log_martians on,
// accept_source_route off. Without a line the kernel has 0 for "all", and for "default" the wrong value of all three.
// A negative rp_filter is lower than 0, so it does not count over an "all" of 0.
func rightValue(param string, n int64) bool {
	switch param {
	case rpFilter:
		return n > 0
	case logMartians:
		return n != 0
	default:
		return n == 0
	}
}

// interfaceFields are the fields of Sysctl that list the interfaces where a parameter is not right.
var interfaceFields = map[string]string{
	acceptRedirects:   "interfaces_accepting_redirects",
	sendRedirects:     "interfaces_sending_redirects",
	rpFilter:          "interfaces_without_rp_filter",
	logMartians:       "interfaces_not_logging_martians",
	acceptSourceRoute: "interfaces_accepting_source_routes",
}

// interfaces is the list of interfaceFields.
func (s *Sysctl) interfaces(param string) *[]string {
	switch param {
	case acceptRedirects:
		return &s.InterfacesAcceptingRedirects
	case sendRedirects:
		return &s.InterfacesSendingRedirects
	case rpFilter:
		return &s.InterfacesWithoutRPFilter
	case logMartians:
		return &s.InterfacesNotLoggingMartians
	default:
		return &s.InterfacesAcceptingSourceRoutes
	}
}

// notAnInterface reports whether a name of net.ipv4.conf is not one of an interface to look at: "all" and "default" are
// parameters of their own, and no packet of a network arrives on the loopback interface, which keeps the kernel's
// default of 1 on most hosts since it has its address before any file is applied.
func notAnInterface(name string) bool { return name == "all" || name == "default" || name == "lo" }

// kernelNumber is a number that the kernel reads: decimal, octal or hexadecimal, and without the other forms of Go.
var kernelNumber = regexp.MustCompile(`^-?(0[xX][0-9a-fA-F]+|[0-9]+)$`)

// sysctlNumber reads a value as the kernel does: the number at its start, of 32 bits. It refuses anything else.
func sysctlNumber(value string) (n int64, ok bool) {
	f := strings.Fields(value)
	if len(f) == 0 || !kernelNumber.MatchString(f[0]) {
		return 0, false
	}
	n, err := strconv.ParseInt(f[0], 0, 32)
	return n, err == nil
}

// redirectValue is a value of a parameter where 0 is off.
func redirectValue(value string) (on, number bool) {
	n, number := sysctlNumber(value)
	return n != 0, number
}

// redirectOff reports whether a value is a number that turns the parameter off.
func redirectOff(value string) bool {
	on, number := redirectValue(value)
	return number && !on
}

// hasInterfaces reports whether the list of a field has an interface. A check that wants none can then decide, whatever is not
// known of the others.
func (s *Sysctl) hasInterfaces(field string) bool {
	for param, f := range interfaceFields {
		if f == field {
			return len(*s.interfaces(param)) > 0
		}
	}
	return false
}

// liveInterfaces sets the interfaces of the running host where a parameter is not right, as the kernel decides it. The
// parameters of "all" and "default" are in Params. It returns the fields that are empty but may lack one, and why.
func (s *Sysctl) liveInterfaces(ctx context.Context, fsys hostfs.FS) (partial, skipped []string) {
	const dir = "/proc/sys/" + sysctlConfDir
	fail := func(err error, params ...string) {
		more := false
		for _, p := range params {
			if f := interfaceFields[p]; !slices.Contains(partial, f) {
				partial = append(partial, f)
				more = true
			}
		}
		if more { // one reason is enough: thousands of interfaces may have the same
			skipped = append(skipped, err.Error())
		}
	}
	// value reads a parameter, and the file it is read from.
	value := func(name, param string) (int64, string, error) {
		file := dir + name + "/" + param
		data, err := fsys.ReadFile(file)
		if err != nil {
			return 0, file, err
		}
		n, number := sysctlNumber(string(data))
		if !number {
			return 0, file, fmt.Errorf("%s: not a number", file)
		}
		return n, file, nil
	}
	on := func(name, param string) (bool, string, error) {
		n, file, err := value(name, param)
		return n != 0, file, err
	}
	// decide adds the interface to the list of the parameter when what the kernel does there is not right.
	decide := func(name, param string) error {
		if slices.Contains(eitherParams, param) { // and "all" is not right
			own, file, err := value(name, param)
			if err == nil && !rightValue(param, own) {
				s.addInterface(name, param, file)
			}
			return err
		}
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
			s.addInterface(name, param, file)
		}
		return nil
	}

	params := slices.Clone(redirectParams)
	for _, param := range eitherParams {
		all, _, err := value("all", param)
		if err == nil && rightValue(param, all) {
			continue
		}
		if err == nil {
			err = decide("default", param)
		}
		if err != nil {
			fail(err, param)
			continue
		}
		params = append(params, param)
	}

	// An interface that is renamed while they are read is gone under its old name: the list is read again for the new one.
	const lists = 3
	seen := map[string]bool{}
	for range lists {
		entries, err := fsys.ReadDir(strings.TrimSuffix(dir, "/"))
		if err != nil {
			fail(fmt.Errorf("the network interfaces: %w", err), params...)
			return slices.DeleteFunc(partial, s.hasInterfaces), skipped
		}
		gone := false
		for _, e := range entries {
			name := e.Name()
			if !e.IsDir() || notAnInterface(name) || seen[name] {
				continue
			}
			if err := ctx.Err(); err != nil {
				fail(fmt.Errorf("the network interfaces: %w", err), params...)
				return partial, skipped
			}
			if len(seen) == maxSysctlInterfaces {
				fail(fmt.Errorf("%s: only the first %d interfaces were looked at", dir, maxSysctlInterfaces), params...)
				return slices.DeleteFunc(partial, s.hasInterfaces), skipped
			}
			seen[name] = true
			for _, param := range params {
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
			return slices.DeleteFunc(partial, s.hasInterfaces), skipped
		}
	}
	fail(fmt.Errorf("%s: interfaces came and went while they were read", dir), params...)
	return slices.DeleteFunc(partial, s.hasInterfaces), skipped
}

// interfaceAt is an interface with where the value that decides comes from.
func interfaceAt(name, source string) string { return name + " (" + source + ")" }

// addInterface adds an interface to the list of a parameter, with where the value that decides comes from.
func (s *Sysctl) addInterface(iface, param, source string) {
	list := s.interfaces(param)
	*list = append(*list, interfaceAt(iface, source))
}

// interfacesFromFiles sets the interfaces where the files leave one of eitherParams wrong, when "all" does not have it
// right: the ones that a line names, and "default". It returns the parameter that leaves the others open and why (no
// reason when its own doubt says it): then an empty list is not known to be empty.
func (s *Sysctl) interfacesFromFiles(param string, states ...map[string]sysctlState) (key string, d sysctlDoubt) {
	allKey, defaultKey, anyKey := interfaceKey("all", param), interfaceKey("default", param), interfaceKey(anyInterface, param)
	all, _ := sysctlNumber(s.Params[allKey].Value) // 0, the kernel's default, when it is not set
	if rightValue(param, all) {
		return "", d
	}
	// agreed is what all ways of reading the files say of a parameter.
	agreed := func(key string) (sysctlState, bool) {
		st := states[0][key]
		return st, st.doubt == sysctlDoubt{} && !slices.ContainsFunc(states, func(m map[string]sysctlState) bool { return !m[key].same(st) })
	}
	for _, key := range interfaceKeys(states...) {
		iface, p, _ := interfaceOfKey(key)
		if st, ok := agreed(key); ok && p == param && st.set {
			if n, number := sysctlNumber(st.setting.Value); number && !rightValue(param, n) {
				s.addInterface(iface, param, st.setting.Source)
			}
		}
	}
	// right is a line that may set a parameter to the right value, whichever tool reads the files.
	right := func(key string) string {
		for _, m := range states {
			line := m[key].on
			if param == acceptSourceRoute {
				line = m[key].zero
			}
			if line != "" {
				return line
			}
		}
		return ""
	}
	if line := right(anyKey); line != "" {
		return anyKey, sysctlDoubt{line, doubtWildcard}
	}
	st, ok := agreed(defaultKey)
	switch n, number := sysctlNumber(st.setting.Value); {
	case ok && st.set && !number:
		return defaultKey, sysctlDoubt{st.at(), doubtNumber}
	case ok && st.set && rightValue(param, n):
		return defaultKey, sysctlDoubt{st.at(), doubtAddress}
	case !ok && right(defaultKey) != "":
		return defaultKey, d
	}
	// Wrong whichever line counts: the kernel's default is wrong too.
	source := st.at()
	if source == "" {
		source = "not set, the kernel's default"
	}
	s.addInterface("default", param, source)
	return "", d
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
	if _, known := interfaceFields[param]; !ok || !known || notAnInterface(iface) {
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
	if _, known := interfaceFields[param]; !ok || !known || notAnInterface(iface) {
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

// interfaceKeys are the keys of the interfaces in the states, in order.
func interfaceKeys(states ...map[string]sysctlState) []string {
	keys := map[string]bool{}
	for _, m := range states {
		for key := range m {
			if _, _, ok := interfaceOfKey(key); ok {
				keys[key] = true
			}
		}
	}
	return slices.Sorted(maps.Keys(keys))
}

// redirectKeys are the ones of the redirects that some line turns on: for the others it does not matter which line is the
// last, or whether a tool applies it.
func redirectKeys(states ...map[string]sysctlState) []string {
	return slices.DeleteFunc(interfaceKeys(states...), func(key string) bool {
		_, param, _ := interfaceOfKey(key)
		return !slices.Contains(redirectParams, param) || !slices.ContainsFunc(states, func(m map[string]sysctlState) bool { return m[key].on != "" })
	})
}
