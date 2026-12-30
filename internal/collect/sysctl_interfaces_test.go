package collect

import (
	"fmt"
	"io/fs"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/with-developer/vmsctl/internal/engine"
	"github.com/with-developer/vmsctl/internal/hostfs"
)

// liveConf is /proc/sys/net/ipv4/conf of a running host: "accept send forwarding" for each name.
func liveConf(values map[string]string) *hostfs.MemFS {
	m := hostfs.NewMemFS().AddFile("/etc/os-release", "ID=ubuntu\nVERSION_ID=\"24.04\"\n", 0o644, 0, 0)
	for name, v := range values {
		f := strings.Fields(v)
		for i, param := range []string{"accept_redirects", "send_redirects", "forwarding"} {
			m.AddFile("/proc/sys/net/ipv4/conf/"+name+"/"+param, f[i]+"\n", 0o644, 0, 0)
		}
	}
	for param, v := range map[string]string{rpFilter: "1\n", logMartians: "1\n", acceptSourceRoute: "0\n"} { // right in "all", so not read elsewhere
		m.AddFile("/proc/sys/net/ipv4/conf/all/"+param, v, 0o644, 0, 0)
	}
	return m
}

func confAt(name, param string) string {
	return name + " (/proc/sys/net/ipv4/conf/" + name + "/" + param + ")"
}

// What the kernel does with each combination of "all" and the interface, as seen on a kernel 7.2: whether a forged redirect
// changed a route, and whether a router answered with one.
func TestLiveRedirectsFollowTheKernel(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		forwarding, all, own int
		accepts, sends       bool
	}{
		{0, 0, 0, false, false},
		{0, 0, 1, true, true},
		{0, 1, 0, true, true},
		{0, 1, 1, true, true},
		{1, 0, 0, false, false},
		{1, 0, 1, false, true},
		{1, 1, 0, false, true},
		{1, 1, 1, true, true},
	} {
		s, complete, skipped := sysctlOf(t, liveConf(map[string]string{
			"all":     fmt.Sprintf("%d %d %d", tt.all, tt.all, tt.forwarding),
			"default": "0 0 0",
			"eth0":    fmt.Sprintf("%d %d %d", tt.own, tt.own, tt.forwarding),
		}), true)
		if !complete || len(skipped) > 0 {
			t.Fatalf("%+v: complete %v, skipped %v", tt, complete, skipped)
		}
		if got := len(s.InterfacesAcceptingRedirects) == 1; got != tt.accepts {
			t.Errorf("%+v: accepting %v", tt, s.InterfacesAcceptingRedirects)
		}
		if got := len(s.InterfacesSendingRedirects) == 1; got != tt.sends {
			t.Errorf("%+v: sending %v", tt, s.InterfacesSendingRedirects)
		}
		if tt.all == 1 && tt.own == 0 && s.InterfacesSendingRedirects[0] != "eth0 (/proc/sys/net/ipv4/conf/all/send_redirects)" {
			t.Errorf("%+v: %v, want the file that decides", tt, s.InterfacesSendingRedirects)
		}
	}
}

func TestLiveRedirectsOfInterfaces(t *testing.T) {
	t.Parallel()
	// A Docker host that had the four parameters set while it ran: it forwards, so nothing accepts, and what was there before sends.
	s, _, _ := sysctlOf(t, liveConf(map[string]string{
		"all": "0 0 1", "default": "0 0 1", "lo": "1 1 1", "docker0": "1 1 1", "eth0": "1 1 1", "eth0.100": "0 1 1", "veth1a2b": "0 0 1",
	}), true)
	if len(s.InterfacesAcceptingRedirects) != 0 {
		t.Errorf("accepting %v, want none", s.InterfacesAcceptingRedirects)
	}
	want := []string{confAt("docker0", "send_redirects"), confAt("eth0", "send_redirects"), confAt("eth0.100", "send_redirects")}
	if !slices.Equal(s.InterfacesSendingRedirects, want) {
		t.Errorf("sending %v, want %v", s.InterfacesSendingRedirects, want)
	}

	// One interface may forward where another does not.
	s, _, _ = sysctlOf(t, liveConf(map[string]string{"all": "0 0 0", "default": "0 0 0", "eth0": "1 0 0", "eth1": "1 0 1"}), true)
	if want := []string{confAt("eth0", "accept_redirects")}; !slices.Equal(s.InterfacesAcceptingRedirects, want) {
		t.Errorf("accepting %v, want %v", s.InterfacesAcceptingRedirects, want)
	}
}

// scanLiveSysctl is the result of the check on a running host.
func scanLiveSysctl(t *testing.T, m *hostfs.MemFS) engine.CheckResult {
	t.Helper()
	return scanSysctlHost(t, hostfs.NewTestHost(m, nil, true))["sysctl.icmp-redirects"]
}

func TestLiveRedirectsCheck(t *testing.T) {
	t.Parallel()
	off := map[string]string{"all": "0 0 0", "default": "0 0 0", "lo": "1 1 0", "eth0": "0 0 0"}
	if got := scanLiveSysctl(t, liveConf(off)); got.Status != engine.StatusPass {
		t.Errorf("all off: %s (%q), want PASS", got.Status, got.Reason)
	}
	// sysctl -p on a host that is up: eth0 has its address already, and keeps its values.
	off["eth0"] = "1 1 0"
	got := scanLiveSysctl(t, liveConf(off))
	if got.Status != engine.StatusFail {
		t.Errorf("eth0 on: %s (%q), want FAIL", got.Status, got.Reason)
	}
	text := fmt.Sprint(got.Evidence)
	for _, want := range []string{confAt("eth0", "accept_redirects"), confAt("eth0", "send_redirects")} {
		if !strings.Contains(text, want) {
			t.Errorf("evidence %s does not name %s", text, want)
		}
	}
	off["eth0"] = "0 0 0"

	// What cannot be read never passes.
	for name, m := range map[string]*hostfs.MemFS{
		"the list":     liveConf(off).SetError("/proc/sys/net/ipv4/conf", fs.ErrPermission),
		"a value":      liveConf(off).SetError("/proc/sys/net/ipv4/conf/eth0/send_redirects", fs.ErrPermission),
		"forwarding":   liveConf(off).SetError("/proc/sys/net/ipv4/conf/eth0/forwarding", fs.ErrPermission),
		"not a number": liveConf(map[string]string{"all": "0 0 0", "default": "0 0 0", "eth0": "0 x 0"}),
	} {
		got := scanLiveSysctl(t, m)
		if got.Status != engine.StatusError || !strings.Contains(got.Reason, "/proc/sys/net/ipv4/conf") {
			t.Errorf("%s: %s (%q), want ERROR that names the path", name, got.Status, got.Reason)
		}
	}
}

// One interface that is on fails, whatever cannot be read of another; an unreadable "forwarding" is no matter for sending.
func TestLiveRedirectsKnownDespiteOthers(t *testing.T) {
	t.Parallel()
	m := liveConf(map[string]string{"all": "0 0 0", "default": "0 0 0", "eth0": "1 1 0", "eth1": "0 0 0"}).
		SetError("/proc/sys/net/ipv4/conf/eth1/forwarding", fs.ErrPermission)
	if got := scanLiveSysctl(t, m); got.Status != engine.StatusFail || !strings.Contains(fmt.Sprint(got.Evidence), "eth0") {
		t.Errorf("%s (%q), want FAIL that names eth0", got.Status, got.Reason)
	}
	m = liveConf(map[string]string{"all": "0 0 0", "default": "0 0 0", "eth1": "0 0 0"}).
		SetError("/proc/sys/net/ipv4/conf/eth1/forwarding", fs.ErrPermission)
	f, err := sysctlCollector{}.Collect(t.Context(), hostfs.NewTestHost(m, nil, true))
	if err != nil || !slices.Equal(f.Partial, []string{"interfaces_accepting_redirects"}) {
		t.Errorf("partial %v (%v), want the accepting ones only", f.Partial, err)
	}
}

// renamingFS renames eth0 to ens3 once eth0 has been listed.
type renamingFS struct {
	before, after hostfs.FS
	listed        bool
}

func (r *renamingFS) now() hostfs.FS {
	if r.listed {
		return r.after
	}
	return r.before
}

func (r *renamingFS) ReadDir(name string) ([]hostfs.FileInfo, error) {
	fsys := r.now()
	r.listed = true
	return fsys.ReadDir(name)
}
func (r *renamingFS) ReadFile(name string) ([]byte, error)       { return r.now().ReadFile(name) }
func (r *renamingFS) Stat(name string) (hostfs.FileInfo, error)  { return r.now().Stat(name) }
func (r *renamingFS) Lstat(name string) (hostfs.FileInfo, error) { return r.now().Lstat(name) }
func (r *renamingFS) ReadLink(name string) (string, error)       { return r.now().ReadLink(name) }

func TestLiveRedirectsOfARenamedInterface(t *testing.T) {
	t.Parallel()
	s := &Sysctl{}
	partial, skipped := s.liveInterfaces(t.Context(), &renamingFS{
		before: liveConf(map[string]string{"all": "0 0 0", "default": "0 0 0", "eth0": "0 1 0"}),
		after:  liveConf(map[string]string{"all": "0 0 0", "default": "0 0 0", "ens3": "0 1 0"}),
	})
	if want := []string{confAt("ens3", "send_redirects")}; !slices.Equal(s.InterfacesSendingRedirects, want) || len(partial)+len(skipped) > 0 {
		t.Errorf("sending %v (partial %v, skipped %v), want %v", s.InterfacesSendingRedirects, partial, skipped, want)
	}
}

func TestLiveRedirectsBound(t *testing.T) {
	t.Parallel()
	values := map[string]string{"all": "0 0 0", "default": "0 0 0", "lo": "1 1 0"}
	for i := range maxSysctlInterfaces {
		values[fmt.Sprintf("veth%04d", i)] = "0 0 0"
	}
	if got := scanLiveSysctl(t, liveConf(values)); got.Status != engine.StatusPass {
		t.Errorf("as many as are looked at: %s (%q), want PASS", got.Status, got.Reason)
	}
	values["wan0"] = "1 1 0" // the last one
	if got := scanLiveSysctl(t, liveConf(values)); got.Status != engine.StatusError || !strings.Contains(got.Reason, "only the first") {
		t.Errorf("one more: %s (%q), want ERROR", got.Status, got.Reason)
	}
}

// The files of a mounted root that set the four parameters to 0, and lines about single interfaces.
func TestRedirectsOfInterfacesFromFiles(t *testing.T) {
	t.Parallel()
	const file = "/etc/sysctl.d/60-net.conf"
	const four = "net.ipv4.conf.all.accept_redirects = 0\nnet.ipv4.conf.default.accept_redirects = 0\n" +
		"net.ipv4.conf.all.send_redirects = 0\nnet.ipv4.conf.default.send_redirects = 0\n"
	for _, tt := range []struct {
		name, lines, later string // later is another file, /etc/sysctl.d/70-net.conf
		want               engine.Status
		says               string // in the evidence of a FAIL or the reason of an ERROR
	}{
		{name: "no line about an interface", want: engine.StatusPass},
		{name: "on for one", lines: "net.ipv4.conf.eth0.send_redirects = 1\n", want: engine.StatusFail, says: "eth0 (" + file + ":5)"},
		{name: "accepting", lines: "net.ipv4.conf.eth0.accept_redirects=1\n", want: engine.StatusFail, says: "eth0 (" + file + ":5)"},
		{name: "with slashes", lines: "net/ipv4/conf/eth0.100/accept_redirects = 1\n", want: engine.StatusFail, says: "eth0.100 (" + file + ":5)"},
		{name: "a dot in the name", lines: "net.ipv4.conf.eth0/100.accept_redirects = 1\n", want: engine.StatusFail, says: "eth0.100 (" + file + ":5)"},
		{name: "off for one", lines: "net.ipv4.conf.eth0.send_redirects = 0\n", want: engine.StatusPass},
		{name: "on, then off", lines: "net.ipv4.conf.eth0.send_redirects = 1\n", later: "net.ipv4.conf.eth0.send_redirects = 0\n", want: engine.StatusPass},
		{name: "off, then on", lines: "net.ipv4.conf.eth0.send_redirects = 0\n", later: "net/ipv4/conf/eth0/send_redirects = 1\n", want: engine.StatusFail, says: "70-net.conf:1"},
		{name: "loopback", lines: "net.ipv4.conf.lo.send_redirects = 1\n", want: engine.StatusPass},
		{name: "another parameter", lines: "net.ipv4.conf.eth0.shared_media = 1\nnet.ipv6.conf.eth0.accept_redirects = 1\n", want: engine.StatusPass},
		{name: "a wildcard that turns it off", lines: "net.ipv4.conf.*.send_redirects = 0\n", want: engine.StatusPass},
		{name: "a wildcard that turns it on", lines: "net.ipv4.conf.*.send_redirects = 1\n", want: engine.StatusError, says: file + ":5"},
		{name: "a wildcard for some", lines: "net/ipv4/conf/eth*/accept_redirects = 1\n", want: engine.StatusError, says: file + ":5"},
		{name: "a wildcard for both", lines: "net.ipv4.conf.*.*_redirects = 1\n", want: engine.StatusError, says: file + ":5"},
		{name: "a wildcard in the parameter only", lines: "net.ipv4.conf.eth0.*_redirects = 1\n", want: engine.StatusError, says: file + ":5"},
		{name: "a class", lines: "net.ipv4.conf.eth[0-9].send_redirects = 1\n", want: engine.StatusError, says: file + ":5"},
		{name: "braces", lines: "net.ipv4.conf.{eth0,eth1}.send_redirects = 1\n", want: engine.StatusError, says: file + ":5"},
		{name: "a wildcard on, then all off", lines: "net.ipv4.conf.*.send_redirects = 1\n", later: "net.ipv4.conf.*.send_redirects = 0\n", want: engine.StatusPass},
		{name: "a wildcard on, then some off", lines: "net.ipv4.conf.*.send_redirects = 1\n", later: "net.ipv4.conf.eth*.send_redirects = 0\n", want: engine.StatusError, says: file + ":5"},
		{name: "a wildcard on, and one named off", lines: "net.ipv4.conf.*.send_redirects = 1\nnet.ipv4.conf.eth0.send_redirects = 0\n", want: engine.StatusError, says: file + ":5"},
		{name: "wildcards of other parameters", lines: "net.ipv4.conf.*.rp_filter = 2\nnet.ipv4.conf.{all,default}.rp_filter = 2\nnet.ipv6.conf.*.accept_redirects = 1\nnet.ipv4.neigh.*.send_redirects = 1\nnet.ipv4.tcp_* = 1\n", want: engine.StatusPass},
		{name: "wildcards of all only", lines: "net.ipv4.conf.all.*_media = 1\n", want: engine.StatusPass},
		{name: "taken out again", lines: "net.ipv4.conf.eth0.send_redirects = 1\n-net.ipv4.conf.eth0.send_redirects\n", want: engine.StatusError, says: file + ":6"},
		// systemd-sysctl keeps the first of two equal lines, so the third does not take the second back.
		{name: "all off, some on, all off again", lines: "net.ipv4.conf.*.send_redirects = 0\nnet.ipv4.conf.eth*.send_redirects = 1\n", later: "net.ipv4.conf.*.send_redirects = 0\n", want: engine.StatusError, says: file + ":6"},
		{name: "off with a remark, as the kernel reads it", lines: "net.ipv4.conf.eth0.send_redirects = 0 # off\nnet.ipv4.conf.eth1.send_redirects = 00\n", want: engine.StatusPass},
		{name: "no value", lines: "net.ipv4.conf.eth0.send_redirects =\n", want: engine.StatusError, says: "not a number"},
		{name: "a word", lines: "net.ipv4.conf.eth0.send_redirects = off\n", want: engine.StatusError, says: file + ":5"},
		{name: "one on, whatever a wildcard does", lines: "net.ipv4.conf.eth0.send_redirects = 1\nnet.ipv4.conf.*.send_redirects = 1\n", want: engine.StatusFail, says: "eth0 (" + file + ":5)"},
		{name: "braces of all and default", lines: "net.ipv4.conf.{all,default}.send_redirects = 1\n", want: engine.StatusPass},
		{name: "braces of all and an interface", lines: "net.ipv4.conf.{all,eth0}.send_redirects = 1\n", want: engine.StatusError, says: file + ":5"},
		{name: "one on and a wildcard for the other parameter", lines: "net.ipv4.conf.eth0.send_redirects = 1\nnet.ipv4.conf.*.accept_redirects = 0\n", want: engine.StatusFail, says: "eth0"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			m := fixtureFS(t, "sysctl-debian-13").AddFile(file, four+tt.lines, 0o644, 0, 0)
			if tt.later != "" {
				m.AddFile("/etc/sysctl.d/70-net.conf", tt.later, 0o644, 0, 0)
			}
			got := scanSysctl(t, m)["sysctl.icmp-redirects"]
			if got.Status != tt.want {
				t.Fatalf("%s (%q, %v), want %s", got.Status, got.Reason, got.Evidence, tt.want)
			}
			if text := got.Reason + fmt.Sprint(got.Evidence); !strings.Contains(text, tt.says) {
				t.Errorf("%s does not say %q", text, tt.says)
			}
		})
	}

	// A line that only one of the two tools reads: a hidden file, and /etc/sysctl.conf with no link to it.
	for _, name := range []string{"/etc/sysctl.d/.70-net.conf", "/etc/sysctl.conf"} {
		for _, line := range []string{"net.ipv4.conf.eth0.send_redirects = 1\n", "net.ipv4.conf.*.send_redirects = 1\n"} {
			m := fixtureFS(t, "sysctl-debian-13").AddFile(file, four, 0o644, 0, 0).AddFile(name, line, 0o644, 0, 0)
			if got := scanSysctl(t, m)["sysctl.icmp-redirects"]; got.Status != engine.StatusError || !strings.Contains(got.Reason, name) {
				t.Errorf("%s: %q: %s (%q), want ERROR that names the file", name, line, got.Status, got.Reason)
			}
		}
	}

	// One of the four that is on fails, whatever is not known of the interfaces.
	m := fixtureFS(t, "sysctl-debian-13").AddFile(file, strings.Replace(four, "= 0", "= 1", 1)+"net.ipv4.conf.*.send_redirects = 1\n", 0o644, 0, 0)
	if got := scanSysctl(t, m)["sysctl.icmp-redirects"]; got.Status != engine.StatusFail {
		t.Errorf("all on: %s (%q), want FAIL", got.Status, got.Reason)
	}
}

// eitherChecks are the checks of eitherParams.
var eitherChecks = map[string]string{rpFilter: "sysctl.rp-filter", logMartians: "sysctl.log-martians", acceptSourceRoute: "sysctl.source-routing"}

// liveValues is a running host with the values of one of eitherParams, and right ones of the others.
func liveValues(param string, values map[string]string) *hostfs.MemFS {
	redirects := map[string]string{}
	for name := range values {
		redirects[name] = "0 0 0"
	}
	m := liveConf(redirects)
	for name, v := range values {
		m.AddFile("/proc/sys/net/ipv4/conf/"+name+"/"+param, v+"\n", 0o644, 0, 0)
	}
	return m
}

// What a kernel 7.2 does with each combination of "all" and the interface: whether a packet from an address without a route
// is dropped, whether a refused source route is logged, and whether a packet with a source route arrives.
func TestLiveEitherParamsFollowTheKernel(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		param    string
		all, own string
		right    bool
	}{
		{rpFilter, "0", "0", false}, {rpFilter, "0", "1", true}, {rpFilter, "0", "2", true}, {rpFilter, "0", "3", true},
		{rpFilter, "1", "0", true}, {rpFilter, "1", "1", true}, {rpFilter, "2", "0", true}, {rpFilter, "3", "0", true},
		{logMartians, "0", "0", false}, {logMartians, "0", "1", true}, {logMartians, "1", "0", true}, {logMartians, "2", "1", true},
		{acceptSourceRoute, "0", "0", true}, {acceptSourceRoute, "0", "1", true}, {acceptSourceRoute, "1", "0", true},
		{acceptSourceRoute, "1", "1", false}, {acceptSourceRoute, "2", "0", true}, {acceptSourceRoute, "2", "1", false},
	} {
		good := "1"
		if tt.param == acceptSourceRoute {
			good = "0"
		}
		m := liveValues(tt.param, map[string]string{"all": tt.all, "default": good, "eth0": tt.own})
		s, complete, skipped := sysctlOf(t, m, true)
		if !complete || len(skipped) > 0 {
			t.Fatalf("%+v: complete %v, skipped %v", tt, complete, skipped)
		}
		want := []string{confAt("eth0", tt.param)}
		if tt.right {
			want = nil
		}
		if got := *s.interfaces(tt.param); !slices.Equal(got, want) {
			t.Errorf("%+v: %v, want %v", tt, got, want)
		}
		status := engine.StatusFail
		if tt.right {
			status = engine.StatusPass
		}
		if got := scanSysctlHost(t, hostfs.NewTestHost(m, nil, true))[eitherChecks[tt.param]]; got.Status != status {
			t.Errorf("%+v: %s (%q), want %s", tt, got.Status, got.Reason, status)
		}
	}
}

func TestLiveEitherParamsChecks(t *testing.T) {
	t.Parallel()
	for param, id := range eitherChecks {
		good, bad := "1", "0"
		if param == acceptSourceRoute {
			good, bad = bad, good
		}
		conf := "/proc/sys/net/ipv4/conf/"
		own := map[string]string{"all": bad, "default": good, "eth0": good, "eth0.100": good, "lo": bad}
		with := func(name, v string) map[string]string {
			m := maps.Clone(own)
			m[name] = v
			return m
		}
		for _, tt := range []struct {
			name string
			m    *hostfs.MemFS
			want engine.Status
			says string
		}{
			{"every interface but the loopback one", liveValues(param, own), engine.StatusPass, ""},
			{"one of them does not", liveValues(param, with("eth0.100", bad)), engine.StatusFail, confAt("eth0.100", param)},
			{"the ones added later do not", liveValues(param, with("default", bad)), engine.StatusFail, confAt("default", param)},
			{"all has it, whatever cannot be read", liveValues(param, with("all", good)).SetError(conf+"eth0/"+param, fs.ErrPermission), engine.StatusPass, ""},
			{"all is not a number", liveValues(param, with("all", "x")), engine.StatusError, ""},
			{"all cannot be read", liveValues(param, own).SetError(conf+"all/"+param, fs.ErrPermission), engine.StatusError, conf + "all/" + param},
			{"default cannot be read", liveValues(param, own).SetError(conf+"default/"+param, fs.ErrPermission), engine.StatusError, conf + "default/" + param},
			{"an interface cannot be read", liveValues(param, own).SetError(conf+"eth0/"+param, fs.ErrPermission), engine.StatusError, conf + "eth0/" + param},
			{"an interface is not a number", liveValues(param, with("eth0", "x")), engine.StatusError, conf + "eth0/" + param},
			{"the list cannot be read", liveValues(param, own).SetError(strings.TrimSuffix(conf, "/"), fs.ErrPermission), engine.StatusError, "permission denied"},
			{"one does not and another cannot be read", liveValues(param, with("eth0", bad)).SetError(conf+"eth0.100/"+param, fs.ErrPermission), engine.StatusFail, confAt("eth0", param)},
		} {
			got := scanSysctlHost(t, hostfs.NewTestHost(tt.m, nil, true))[id]
			if got.Status != tt.want || !strings.Contains(got.Reason+fmt.Sprint(got.Evidence), tt.says) {
				t.Errorf("%s: %s: %s (%q, %v), want %s with %q", param, tt.name, got.Status, got.Reason, got.Evidence, tt.want, tt.says)
			}
		}
	}
}

// The files of a mounted root. good and bad stand for the value of each parameter, P for the parameter.
func TestEitherParamsFromFiles(t *testing.T) {
	t.Parallel()
	const file = "/etc/sysctl.d/60-net.conf"
	for _, tt := range []struct {
		name, lines string
		want        engine.Status
		says        string
	}{
		{"all", "conf.all.P = good\n", engine.StatusPass, ""},
		{"all, whatever the others say", "conf.all.P = good\nconf.default.P = bad\nconf.eth0.P = bad\nconf.*.P = bad\n", engine.StatusPass, ""},
		{"only all is wrong, and the kernel's default", "conf.all.P = bad\n", engine.StatusFail, "default (not set, the kernel's default)"},
		{"all and default are wrong", "conf.all.P = bad\nconf.default.P = bad\n", engine.StatusFail, "default (" + file + ":2)"},
		{"default has it", "conf.all.P = bad\nconf.default.P = good\n", engine.StatusError, file + ":2: net.ipv4.conf.default.P: an interface that has an address"},
		{"a wildcard has it", "conf.all.P = bad\nconf.*.P = good\n", engine.StatusError, file + ":2"},
		{"a wildcard has it, and default does not", "conf.all.P = bad\nconf.default.P = bad\nconf.*.P = good\n", engine.StatusError, file + ":3"},
		{"a wildcard for some", "conf.all.P = bad\nconf.eth*.P = good\n", engine.StatusError, file + ":2"},
		{"a wildcard that does not have it", "conf.all.P = bad\nconf.default.P = bad\nconf.*.P = bad\n", engine.StatusFail, "default (" + file + ":2)"},
		{"an interface has it, the ones added later do not", "conf.all.P = bad\nconf.eth0.P = good\n", engine.StatusFail, "default (not set"},
		{"an interface does not", "conf.all.P = bad\nconf.default.P = good\nconf.eth0.P = bad\n", engine.StatusFail, "eth0 (" + file + ":3)"},
		{"an interface does not, whatever a wildcard says", "conf.all.P = bad\nconf.eth0.P = bad\nconf.*.P = good\n", engine.StatusFail, "eth0 (" + file + ":2)"},
		{"an interface that is taken out", "conf.all.P = bad\nconf.default.P = good\nconf.eth0.P = bad\n-conf.eth0.P\n", engine.StatusError, file + ":2"},
		{"an interface with a word", "conf.all.P = bad\nconf.default.P = good\nconf.eth0.P = off\n", engine.StatusError, file + ":2"},
		{"the loopback interface does not matter", "conf.all.P = bad\nconf.default.P = good\nconf.lo.P = bad\n", engine.StatusError, file + ":2"},
		{"a wildcard that does not have it, and nothing for default", "conf.all.P = bad\nconf.*.P = bad\n", engine.StatusFail, "default (" + file + ":2)"},
		{"a class that covers default", "conf.all.P = bad\nconf.[d]efault.P = good\n", engine.StatusError, file + ":2"},
		{"all is a word", "conf.all.P = many\n", engine.StatusError, file + ":1: net.ipv4.conf.all.P: not a number"},
		{"all is more than the kernel takes", "conf.all.P = 4294967296\nconf.default.P = bad\n", engine.StatusError, file + ":1: net.ipv4.conf.all.P: not a number"},
		// strconv and CEL take these, the kernel does not and keeps what it had.
		{"all with a plus sign", "conf.all.P = bad\nconf.all.P = +good\n", engine.StatusError, file + ":2: net.ipv4.conf.all.P: not a number"},
		{"default is a word", "conf.all.P = bad\nconf.default.P = many\n", engine.StatusError, file + ":2: net.ipv4.conf.default.P: not a number"},
		{"only default, as systemd's file has it with a wildcard", "conf.default.P = good\nconf.*.P = good\n-conf.all.P\n", engine.StatusError, ""}, // an interface with an address has it from the wildcard only
		{"only a wildcard", "conf.*.P = good\n", engine.StatusError, file + ":1"},
	} {
		for param, id := range eitherChecks {
			good, bad := "1", "0"
			if param == acceptSourceRoute {
				good, bad = bad, good
			}
			text := strings.NewReplacer("conf.", "net.ipv4.conf.", "P", param, "good", good, "bad", bad).Replace(tt.lines)
			m := hostfs.NewMemFS().AddFile("/etc/os-release", "ID=debian\nVERSION_ID=13\n", 0o644, 0, 0).AddFile(file, text, 0o644, 0, 0)
			got := scanSysctl(t, m)[id]
			says, want := strings.ReplaceAll(tt.says, "P", param), tt.want
			if param == acceptSourceRoute && strings.HasPrefix(tt.name, "only default, as") {
				want = engine.StatusPass // the kernel's default of "all" is right, and enough alone
			}
			if got.Status != want || !strings.Contains(got.Reason+fmt.Sprint(got.Evidence), says) {
				t.Errorf("%s: %s: %s (%q, %v), want %s with %q", param, tt.name, got.Status, got.Reason, got.Evidence, want, says)
			}
		}
	}

	// Where the files leave "all" at the kernel's default, the interfaces decide.
	got := scanSysctl(t, fixtureFS(t, "sysctl-debian-13"))["sysctl.rp-filter"]
	if want := "/usr/lib/sysctl.d/50-default.conf:26: net.ipv4.conf.*.rp_filter: set by a wildcard key"; got.Status != engine.StatusError || !strings.Contains(got.Reason, want) {
		t.Errorf("%s (%q), want ERROR (%q)", got.Status, got.Reason, want)
	}

	// Where the tools do not agree, nothing passes: a hidden file, and /etc/sysctl.conf with no link to it.
	for param, id := range eitherChecks {
		good, bad := "1", "0"
		if param == acceptSourceRoute {
			good, bad = bad, good
		}
		for _, name := range []string{"/etc/sysctl.d/.70-net.conf", "/etc/sysctl.conf"} {
			for _, line := range []string{"all", "default", "*"} {
				m := hostfs.NewMemFS().AddFile("/etc/os-release", "ID=debian\nVERSION_ID=13\n", 0o644, 0, 0).
					AddFile("/etc/sysctl.d/-net.conf", "net.ipv4.conf.all."+param+" = "+bad+"\nnet.ipv4.conf.default."+param+" = "+bad+"\n", 0o644, 0, 0).
					AddFile(name, "net.ipv4.conf."+line+"."+param+" = "+good+"\n", 0o644, 0, 0)
				if got := scanSysctl(t, m)[id]; got.Status != engine.StatusError {
					t.Errorf("%s: %s of %s: %s (%q), want ERROR", param, line, name, got.Status, got.Reason)
				}
			}
		}
	}
}

// comeAndGoFS has other interfaces each time they are listed, and the ones it lists are gone when they are read.
type comeAndGoFS struct {
	hostfs.FS
	lists int
}

func (c *comeAndGoFS) ReadDir(name string) ([]hostfs.FileInfo, error) {
	c.lists++
	veth := fmt.Sprintf("veth%d", c.lists)
	return liveConf(map[string]string{veth: "0 0 0"}).ReadDir(name)
}

// No list of the interfaces that was seen whole: nothing is known, for every parameter, whatever else could not be read.
func TestLiveInterfacesThatComeAndGo(t *testing.T) {
	t.Parallel()
	m := liveConf(map[string]string{"all": "0 0 0", "default": "0 0 0"}).
		AddFile("/proc/sys/net/ipv4/conf/all/rp_filter", "0\n", 0o644, 0, 0).AddFile("/proc/sys/net/ipv4/conf/default/rp_filter", "1\n", 0o644, 0, 0).
		SetError("/proc/sys/net/ipv4/conf/all/log_martians", fs.ErrPermission)
	s := &Sysctl{}
	partial, _ := s.liveInterfaces(t.Context(), &comeAndGoFS{FS: m})
	slices.Sort(partial)
	want := []string{"interfaces_accepting_redirects", "interfaces_not_logging_martians", "interfaces_sending_redirects", "interfaces_without_rp_filter"}
	if !slices.Equal(partial, want) {
		t.Errorf("partial %v, want %v", partial, want)
	}
}

func TestSysctlNumber(t *testing.T) {
	t.Parallel()
	for value, want := range map[string]int64{"0": 0, "1": 1, "00": 0, "010": 8, "0x1F": 31, "-1": -1, "1 # on": 1, "2147483647": 2147483647} {
		if n, ok := sysctlNumber(value); !ok || n != want {
			t.Errorf("%q: %d %v, want %d", value, n, ok, want)
		}
	}
	for _, value := range []string{"", "on", "08", "1_0", "0b1", "0o1", "0x", "0x_1", "+1", "1;", "2147483648", "4294967296", "1.0"} {
		if n, ok := sysctlNumber(value); ok {
			t.Errorf("%q: %d, want no number", value, n)
		}
	}
}
