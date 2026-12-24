package collect

import (
	"fmt"
	"io/fs"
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
	return m
}

func confAt(name, param string) string {
	return name + " (/proc/sys/net/ipv4/conf/" + name + "/" + param + ")"
}

// What the kernel does with each combination of "all" and the interface, as seen on a kernel 7.2: whether a forged redirect
// changed a route, and whether a router answered with one.
func TestLiveRedirectsFollowTheKernel(t *testing.T) {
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
	s := &Sysctl{}
	partial, skipped := s.liveRedirects(t.Context(), &renamingFS{
		before: liveConf(map[string]string{"all": "0 0 0", "default": "0 0 0", "eth0": "0 1 0"}),
		after:  liveConf(map[string]string{"all": "0 0 0", "default": "0 0 0", "ens3": "0 1 0"}),
	})
	if want := []string{confAt("ens3", "send_redirects")}; !slices.Equal(s.InterfacesSendingRedirects, want) || len(partial)+len(skipped) > 0 {
		t.Errorf("sending %v (partial %v, skipped %v), want %v", s.InterfacesSendingRedirects, partial, skipped, want)
	}
}

func TestLiveRedirectsBound(t *testing.T) {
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
