package collect

import (
	"context"
	"io/fs"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/with-developer/vmsctl/internal/engine"
	"github.com/with-developer/vmsctl/internal/hostfs"
)

// effectiveFirewall is what the facts say of a firewall: its value and source, "" when it is absent, or why it is unknown.
func effectiveFirewall(t *testing.T, m *hostfs.MemFS, name string) (string, engine.Facts) {
	t.Helper()
	got, err := collect(t, firewallCollector{}, m)
	if err != nil {
		t.Fatal(err)
	}
	if slices.Contains(got.Unknown, "effective."+name) {
		return "unknown: " + strings.Join(got.Skipped, "; "), got
	}
	s, ok := got.Value.(*Firewall).Effective[name]
	if !ok {
		return "", got
	}
	return s.Value + " at " + s.Source, got
}

// The files that the packages install, in Ubuntu 24.04 and Rocky Linux 9.
func TestFirewallsOfRealDistributions(t *testing.T) {
	t.Parallel()
	if got, f := effectiveFirewall(t, fixtureFS(t, "firewall/ubuntu-24.04"), "ufw"); got != "filtered at /etc/default/ufw:11" || len(f.Skipped) > 0 {
		t.Errorf("ufw: %q, %v", got, f.Skipped)
	}
	if got, f := effectiveFirewall(t, fixtureFS(t, "firewall/rocky-9"), "firewalld"); got != "filtered at /etc/firewalld/firewalld.conf:6" || len(f.Skipped) > 0 {
		t.Errorf("firewalld: %q, %v", got, f.Skipped)
	}
}

// The files of ufw in Ubuntu 24.04, changed; each case was tried with ufw-init, which left the INPUT chain with the policy DROP or
// ACCEPT accordingly.
func TestUfwInput(t *testing.T) {
	t.Parallel()
	const accept = "ufw accepts incoming traffic that no rule denies (DEFAULT_INPUT_POLICY is ACCEPT)"
	const notValid = "open: DEFAULT_INPUT_POLICY is not ACCEPT, DROP or REJECT (in capitals), so ufw sets no policy for incoming traffic at /etc/default/ufw:2"
	const line = " at /etc/default/ufw:2"
	for name, tc := range map[string]struct{ defaults, conf, rules, want string }{
		"stock":               {`DEFAULT_INPUT_POLICY="DROP"`, "", "", "filtered" + line},
		"reject":              {`DEFAULT_INPUT_POLICY='REJECT' # x`, "", "", "filtered" + line},
		"accept":              {`DEFAULT_INPUT_POLICY="ACCEPT"`, "", "-A ufw-user-input -p tcp --dport 22 -j ACCEPT\n", "open: " + accept + line},
		"a comment":           {`DEFAULT_INPUT_POLICY=ACCEPT # x`, "", "", "open: " + accept + line},
		"the last one":        {"DEFAULT_INPUT_POLICY=\"DROP\"\nDEFAULT_INPUT_POLICY=ACCEPT", "", "", "open: " + accept + " at /etc/default/ufw:3"},
		"commented out":       {"DEFAULT_INPUT_POLICY=\"DROP\"\n#DEFAULT_INPUT_POLICY=ACCEPT", "", "", "filtered" + line},
		"ufw.conf is later":   {`DEFAULT_INPUT_POLICY="DROP"`, "DEFAULT_INPUT_POLICY=ACCEPT\n", "", "open: " + accept + " at /etc/ufw/ufw.conf:2"},
		"lower case":          {`DEFAULT_INPUT_POLICY="drop"`, "", "", notValid},
		"not set":             {"", "", "", "open: DEFAULT_INPUT_POLICY is not set, so ufw sets no policy for incoming traffic at /etc/default/ufw"},
		"another key":         {`DEFAULT_OUTPUT_POLICY="ACCEPT"` + "\n" + `DEFAULT_INPUT_POLICY="DROP"`, "", "", "filtered at /etc/default/ufw:3"},
		"beside another":      {`IPV6=yes; DEFAULT_INPUT_POLICY="ACCEPT"`, "", "", "open: " + accept + line},
		"over two lines":      {"IPT_MODULES=\"a\nb\"\nDEFAULT_INPUT_POLICY=DROP", "", "", "filtered at /etc/default/ufw:4"},
		"by a command":        {`[ -e /x ] || DEFAULT_INPUT_POLICY="PLANTED"`, "", "", "unknown: /etc/default/ufw:2: more than an assignment, so what the shell makes of the file is not known"},
		"computed":            {`DEFAULT_INPUT_POLICY="$PLANTED"`, "", "", "unknown: /etc/default/ufw:2: the value of DEFAULT_INPUT_POLICY is computed by the shell"},
		"no file":             {"-", "", "", "open: /etc/default/ufw is missing or empty, so ufw does not start at /etc/default/ufw"},
		"accept, with a deny": {`DEFAULT_INPUT_POLICY="ACCEPT"`, "", "-A ufw-user-input -i eth0 -p tcp --dport 3306 -j DROP\n", "review: " + accept + "; it has rules that deny some" + line},
		"a deny for outgoing traffic, and a limit": {`DEFAULT_INPUT_POLICY="ACCEPT"`, "",
			"-A ufw-user-output -p tcp --dport 25 -j DROP\n-A ufw-user-input -p tcp --dport 22 -j ufw-user-limit\n-A ufw-user-limit -j REJECT\n", "open: " + accept + line},
	} {
		m := hostfs.NewMemFS().AddFile("/etc/ufw/ufw.conf", "ENABLED=yes\n"+tc.conf, 0o644, 0, 0).AddFile("/etc/ufw/user.rules", "*filter\n"+tc.rules+"COMMIT\n", 0o640, 0, 0)
		if tc.defaults != "-" {
			m.AddFile("/etc/default/ufw", "# ufw\n"+tc.defaults+"\n", 0o644, 0, 0)
		}
		if got, _ := effectiveFirewall(t, m, "ufw"); got != tc.want {
			t.Errorf("%s: %q, want %q", name, got, tc.want)
		}
	}
}

func TestUfwUnreadable(t *testing.T) {
	t.Parallel()
	build := func(policy string) *hostfs.MemFS {
		return hostfs.NewMemFS().AddFile("/etc/ufw/ufw.conf", "ENABLED=yes\n", 0o644, 0, 0).
			AddFile("/etc/default/ufw", "DEFAULT_INPUT_POLICY="+policy+"\n", 0o644, 0, 0).AddFile("/etc/ufw/user.rules", "", 0o640, 0, 0)
	}
	for file, want := range map[string]string{ // the rules are not needed when what they do not name is dropped
		"/etc/ufw/user.rules": "filtered at /etc/default/ufw:1",
		"/etc/default/ufw":    "unknown: ",
		"/etc/ufw/ufw.conf":   "unknown: ",
	} {
		got, f := effectiveFirewall(t, build("DROP").SetError(file, fs.ErrPermission), "ufw")
		if !strings.HasPrefix(got, want) {
			t.Errorf("%s: %q", file, got)
		}
		if enabled := !slices.Contains(f.Unknown, "ufw"); enabled != (file == "/etc/ufw/user.rules") {
			t.Errorf("%s: unknown %v", file, f.Unknown)
		}
	}
	if got, _ := effectiveFirewall(t, build("ACCEPT").SetError("/etc/ufw/user.rules", fs.ErrPermission), "ufw"); !strings.HasPrefix(got, "unknown: ") {
		t.Errorf("rules: %q", got)
	}
}

func TestUfwEnabled(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{
		"ENABLED=yes # on\n":          "yes", // run by a shell: the comment is not part of the value
		"ENABLED=yes\t# on\n":         "yes",
		"ENABLED=yes\n":               "yes",
		"ENABLED=\"YES\"\n":           "yes",
		"ENABLED=Yes\n":               "Yes", // ufw does not take it for yes
		"# ENABLED=yes\nENABLED=no\n": "no",
		"ENABLED=no\nENABLED=yes\n":   "yes", // the last wins
		"ENABLED=yes\r\n":             "yes\r",
		"ENABLED=maybe\n":             "maybe",
		"# ENABLED=yes\n":             "", // not set
	} {
		m := hostfs.NewMemFS().AddFile("/etc/ufw/ufw.conf", in, 0o644, 0, 0)
		fw, complete := firewallOf(t, m)
		if s, set := fw.Ufw.Settings["enabled"]; !complete || s.Value != want || set != (want != "") {
			t.Errorf("%q = %+v, want %q", in, s, want)
		}
	}
}

// The unit of a ufw that is off starts, loads nothing and is active: only a start after the change of ufw.conf says that the rules are loaded.
func TestUfwStartedSinceChange(t *testing.T) {
	t.Parallel()
	const started = "/run/systemd/units/invocation:ufw.service"
	host := func() *hostfs.MemFS {
		return hostfs.NewMemFS().AddFile("/etc/ufw/ufw.conf", "ENABLED=yes\n", 0o644, 0, 0).AddFile("/etc/default/ufw", "IPV6=yes\n", 0o644, 0, 0)
	}
	up := func(d time.Duration) *hostfs.MemFS {
		return host().AddSymlink(started, "3825e99a").SetChanged(started, d)
	}
	for name, tt := range map[string]struct {
		m    *hostfs.MemFS
		live bool
		want bool
	}{
		"started after":    {up(time.Hour), true, true},
		"at the same time": {up(0), true, false},
		"started before":   {up(-time.Hour), true, false},
		"not started":      {host(), true, false},
		"a mounted root":   {up(time.Hour), false, false},
		"defaults changed": {up(time.Hour).SetChanged("/etc/default/ufw", 2*time.Hour), true, true}, // `ufw default deny`
		"defaults turn it on": {up(time.Hour).AddFile("/etc/ufw/ufw.conf", "LOGLEVEL=low\n", 0o644, 0, 0).
			AddFile("/etc/default/ufw", "ENABLED=yes\n", 0o644, 0, 0).SetChanged("/etc/default/ufw", 2*time.Hour), true, false},
	} {
		f, err := firewallCollector{}.Collect(context.Background(), hostfs.NewTestHost(tt.m, nil, tt.live))
		if err != nil {
			t.Fatal(err)
		}
		if got := f.Value.(*Firewall).Ufw.StartedSinceChange; got != tt.want {
			t.Errorf("%s: %v, want %v", name, got, tt.want)
		}
	}
}

// ufw-init and ufw-init-functions end with an error when one of the first two is not there or is empty ([ -s ]). `apt-get remove ufw`
// leaves both, and the link that enables the unit.
func TestUfwMissingFile(t *testing.T) {
	t.Parallel()
	const conf, defaults, init = "/etc/ufw/ufw.conf", "/etc/default/ufw", "/usr/lib/ufw/ufw-init"
	for name, tc := range map[string]struct {
		files map[string]string
		want  string
	}{
		"all":               {map[string]string{conf: "ENABLED=yes\n", defaults: "IPV6=yes\n", init: "#!/bin/sh\n"}, ""},
		"without /usr/lib":  {map[string]string{conf: "ENABLED=yes\n", defaults: "IPV6=yes\n", "/lib/ufw/ufw-init": "#!/bin/sh\n"}, ""},
		"package removed":   {map[string]string{conf: "ENABLED=yes\n", defaults: "IPV6=yes\n"}, init},
		"no defaults":       {map[string]string{conf: "ENABLED=yes\n"}, defaults},
		"empty defaults":    {map[string]string{conf: "ENABLED=yes\n", defaults: ""}, defaults},
		"a blank line":      {map[string]string{conf: "ENABLED=yes\n", defaults: "\n", init: "#!/bin/sh\n"}, ""},
		"empty conf":        {map[string]string{conf: "", defaults: "ENABLED=yes\n"}, conf},
		"ufw not installed": {map[string]string{defaults: "IPV6=yes\n"}, ""},
	} {
		m := hostfs.NewMemFS()
		for file, text := range tc.files {
			m.AddFile(file, text, 0o644, 0, 0)
		}
		if fw, complete := firewallOf(t, m); !complete || fw.Ufw.Missing != tc.want {
			t.Errorf("%s: missing %q (complete: %t), want %q", name, fw.Ufw.Missing, complete, tc.want)
		}
	}
	m := hostfs.NewMemFS().AddFile(conf, "ENABLED=yes\n", 0o644, 0, 0).AddFile(defaults, "", 0o644, 0, 0).SetError(defaults, fs.ErrPermission)
	if got, err := (firewallCollector{}).Collect(t.Context(), &hostfs.Host{FS: m}); err != nil || !slices.Contains(got.Unknown, "ufw") {
		t.Errorf("a file that cannot be read: %+v, %v", got, err)
	}
}

const (
	zonePublic  = "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<zone>\n  <short>Public</short>\n  <service name=\"ssh\"/>\n  <forward/>\n</zone>\n"
	zoneTrusted = "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<zone target=\"ACCEPT\">\n  <short>Trusted</short>\n  <forward/>\n</zone>\n"
)

func zoneWith(target, elements string) string {
	return "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<zone target=\"" + target + "\">\n" + elements + "</zone>\n"
}

// The configuration of firewalld in Rocky Linux 9, changed. The default zone of each firewalld.conf is what firewall-offline-cmd
// --get-default-zone said, and --check-config of one that does not exist.
func TestFirewalldInput(t *testing.T) {
	t.Parallel()
	const (
		zones   = "/etc/firewalld/zones/"
		conf    = " at /etc/firewalld/firewalld.conf:2"
		trusted = "the default zone trusted accepts everything (its target is ACCEPT)"
	)
	for name, tc := range map[string]struct {
		conf  string
		files map[string]string
		want  string
	}{
		"stock":                         {"DefaultZone=public", nil, "filtered" + conf},
		"trusted":                       {"DefaultZone=trusted", nil, "open: " + trusted + conf},
		"spaces":                        {" DefaultZone = trusted ", nil, "open: " + trusted + conf},
		"the first counts":              {"DefaultZone=public\nDefaultZone=trusted", nil, "filtered" + conf},
		"no comment after":              {"DefaultZone=trusted # x", nil, "filtered at /usr/lib/firewalld/zones/public.xml"},
		"commented out":                 {"#DefaultZone=trusted\nDefaultZone=public", nil, "filtered at /etc/firewalld/firewalld.conf:3"},
		"no such zone":                  {"DefaultZone=nope", nil, "filtered at /usr/lib/firewalld/zones/public.xml"},
		"not set":                       {"", nil, "filtered at /etc/firewalld/firewalld.conf"},
		"a zone of its own":             {"DefaultZone=lan", map[string]string{zones + "lan.xml": zoneWith("ACCEPT", "")}, "open: the default zone lan accepts everything (its target is ACCEPT)" + conf},
		"public changed":                {"DefaultZone=public", map[string]string{zones + "public.xml": zoneWith("ACCEPT", "")}, "open: the default zone public accepts everything (its target is ACCEPT)" + conf},
		"trusted changed":               {"DefaultZone=trusted", map[string]string{zones + "trusted.xml": zoneWith("DROP", "")}, "filtered" + conf},
		"the old copy":                  {"DefaultZone=public", map[string]string{zones + "public.xml.old": zoneTrusted}, "filtered" + conf},
		"a container bridge":            {"DefaultZone=public", map[string]string{zones + "trusted.xml": zoneWith("ACCEPT", `<interface name="docker0"/><interface name="cni-podman0"/><interface name="lo"/><interface name="br-0a1b2c3d4e5f"/><source address="10.88.0.0/16"/>`)}, "filtered" + conf},
		"an interface":                  {"DefaultZone=public", map[string]string{zones + "trusted.xml": zoneWith("ACCEPT", `<interface name="eth1"/><interface name="docker0"/>`)}, "review: everything is accepted from eth1 (zone trusted)" + conf},
		"every address":                 {"DefaultZone=public", map[string]string{zones + "trusted.xml": zoneWith("ACCEPT", `<source address="0.0.0.0/0"/>`)}, "open: the zone trusted accepts everything (its target is ACCEPT) and is for every address (0.0.0.0/0) at " + zones + "trusted.xml"},
		"every address, with a netmask": {"DefaultZone=public", map[string]string{zones + "lan.xml": zoneWith("ACCEPT", `<source address="0.0.0.0/0.0.0.0"/>`)}, "open: the zone lan accepts everything (its target is ACCEPT) and is for every address (0.0.0.0/0.0.0.0) at " + zones + "lan.xml"},
		"half of the addresses":         {"DefaultZone=public", map[string]string{zones + "lan.xml": zoneWith("ACCEPT", `<source address="0.0.0.0/1"/><source address="128.0.0.0/128.0.0.0"/>`)}, "review: everything is accepted from 0.0.0.0/1 (zone lan), 128.0.0.0/128.0.0.0 (zone lan)" + conf},
		"private networks":              {"DefaultZone=public", map[string]string{zones + "lan.xml": zoneWith("ACCEPT", `<source address="10.0.0.0/8"/><source address="192.168.0.0/255.255.0.0"/><source address="fc00::/7"/><source address="192.0.2.1"/><source address="00:11:22:33:44:55"/><source ipset="x"/>`)}, "filtered" + conf},
		"trusted, but a bridge":         {"DefaultZone=trusted", map[string]string{zones + "public.xml": zoneWith("default", `<interface name="docker0"/>`)}, "open: " + trusted + conf},
		"every address of 6":            {"DefaultZone=public", map[string]string{zones + "lan.xml": zoneWith("ACCEPT", `<source address="::/0"/>`)}, "open: the zone lan accepts everything (its target is ACCEPT) and is for every address (::/0) at " + zones + "lan.xml"},
		"a rule's source":               {"DefaultZone=public", map[string]string{zones + "lan.xml": zoneWith("ACCEPT", `<rule><source address="0.0.0.0/0"/><drop/></rule>`)}, "filtered" + conf},
		"trusted, but some":             {"DefaultZone=trusted", map[string]string{zones + "public.xml": zoneWith("default", `<interface name="eth0"/>`)}, "review: " + trusted + "; some interfaces are in a zone that does not" + conf},
		"a zone in parts":               {"DefaultZone=trusted", map[string]string{zones + "trusted/a.xml": zoneTrusted}, "filtered" + conf}, // the parts have no target
		"not XML":                       {"DefaultZone=public", map[string]string{zones + "lan.xml": "PLANTED"}, "unknown: " + zones + "lan.xml: not a zone of firewalld"},
	} {
		m := hostfs.NewMemFS().AddFile("/usr/lib/firewalld/zones/public.xml", zonePublic, 0o644, 0, 0).AddFile("/usr/lib/firewalld/zones/trusted.xml", zoneTrusted, 0o644, 0, 0).
			AddFile("/etc/firewalld/firewalld.conf", "# firewalld config file\n"+tc.conf+"\nCleanupOnExit=yes\n", 0o644, 0, 0)
		for file, text := range tc.files {
			m.AddFile(file, text, 0o644, 0, 0)
		}
		if got, _ := effectiveFirewall(t, m, "firewalld"); got != tc.want {
			t.Errorf("%s: %q, want %q", name, got, tc.want)
		}
	}
}

func TestFirewalldUnreadable(t *testing.T) {
	t.Parallel()
	if got, f := effectiveFirewall(t, hostfs.NewMemFS(), "firewalld"); got != "" || len(f.Unknown) > 0 {
		t.Errorf("not installed: %q, %v", got, f.Unknown)
	}
	for _, file := range []string{"/etc/firewalld", "/etc/firewalld/firewalld.conf", "/etc/firewalld/zones", "/etc/firewalld/zones/lan.xml", "/usr/lib/firewalld/zones/public.xml", "/usr/lib/firewalld/zones"} {
		m := hostfs.NewMemFS().AddFile("/usr/lib/firewalld/zones/public.xml", zonePublic, 0o644, 0, 0).
			AddFile("/etc/firewalld/firewalld.conf", "DefaultZone=public\n", 0o644, 0, 0).AddFile("/etc/firewalld/zones/lan.xml", zonePublic, 0o644, 0, 0).
			SetError(file, fs.ErrPermission)
		if got, _ := effectiveFirewall(t, m, "firewalld"); !strings.HasPrefix(got, "unknown: ") {
			t.Errorf("%s: %q", file, got)
		}
	}
	m := hostfs.NewMemFS().AddFile("/etc/firewalld/firewalld.conf", "DefaultZone=public\n", 0o644, 0, 0)
	if got, _ := effectiveFirewall(t, m, "firewalld"); !strings.HasPrefix(got, "unknown: ") {
		t.Errorf("no zones: %q", got)
	}
}

func FuzzUfwDefaults(f *testing.F) {
	fuzzCollector(f, firewallCollector{}, "/etc/default/ufw", "firewall/ubuntu-24.04")
}

func FuzzFirewalldConf(f *testing.F) {
	fuzzCollector(f, firewallCollector{}, "/etc/firewalld/firewalld.conf", "firewall/rocky-9")
}

func FuzzFirewalldZone(f *testing.F) {
	fuzzCollector(f, firewallCollector{}, "/usr/lib/firewalld/zones/public.xml", "firewall/rocky-9")
}

// ES-23 on a running system: what systemd says of the firewall units, and what it means. The states are those that Debian 12, Ubuntu
// 22.04 to 26.04, Rocky Linux 9 and 10 and Amazon Linux 2023 had with systemd running (#689): firewalld runs as a daemon and
// Whether the rules of firewalld stay after `systemctl stop firewalld`, as firewalld of Rocky Linux 9 and Debian 12 did with each of these.
func TestFirewalldKeepsRules(t *testing.T) {
	t.Parallel()
	for conf, want := range map[string]bool{
		"":                                     false,
		"CleanupOnExit=yes":                    false,
		"CleanupOnExit=no":                     true,
		"CleanupOnExit=NO":                     true,
		"CleanupOnExit=False":                  true,
		" CleanupOnExit = no":                  true,
		"CleanupOnExit=off":                    false,
		"CleanupOnExit=n":                      false,
		"CleanupOnExit=\"no\"":                 false,
		"CleanupOnExit=no # comment":           false,
		"#CleanupOnExit=no":                    false,
		"CleanupOnExit=yes\nCleanupOnExit=no":  false,
		"CleanupModulesOnExit=no\nLockdown=no": false,
	} {
		m := hostfs.NewMemFS().AddFile("/etc/firewalld/firewalld.conf", "DefaultZone=public\n"+conf+"\n", 0o644, 0, 0)
		facts, err := firewallCollector{}.Collect(t.Context(), hostfs.NewTestHost(m, nil, false))
		if err != nil {
			t.Fatal(err)
		}
		if got := facts.Value.(*Firewall).Firewalld.KeepsRules; got != want {
			t.Errorf("%q: %v, want %v", conf, got, want)
		}
	}
	m := hostfs.NewMemFS().AddFile("/etc/firewalld/firewalld.conf", "", 0o600, 0, 0).SetError("/etc/firewalld/firewalld.conf", fs.ErrPermission)
	facts, err := firewallCollector{}.Collect(t.Context(), hostfs.NewTestHost(m, nil, false))
	if err != nil || !slices.Contains(facts.Unknown, "firewalld") {
		t.Errorf("a firewalld.conf that cannot be read: unknown %v, %v", facts.Unknown, err)
	}
}

// takes its rules away when it stops, the others load rules and stay "active exited"; `ufw enable` does not start ufw.service.
func TestFirewallActive(t *testing.T) {
	t.Parallel()
	const (
		oneshot = "[Service]\nType=oneshot\nRemainAfterExit=yes\nExecStart=/usr/sbin/load start\n[Install]\nWantedBy=multi-user.target\n"
		wants   = "/etc/systemd/system/multi-user.target.wants/"
		lib     = "/usr/lib/systemd/system/"
	)
	const pass, fail, manual, none, unsure = engine.StatusPass, engine.StatusFail, engine.StatusManual, engine.StatusNotApplicable, engine.StatusError
	unit := func(m *hostfs.MemFS, name string) {
		m.AddFile(lib+name, oneshot, 0o644, 0, 0).AddSymlink(wants+name, lib+name)
	}
	ufw := func(m *hostfs.MemFS) {
		unit(m, "ufw.service")
		m.AddFile("/etc/ufw/ufw.conf", "ENABLED=yes\n", 0o644, 0, 0).AddFile("/etc/default/ufw", "DEFAULT_INPUT_POLICY=\"DROP\"\n", 0o644, 0, 0).
			AddFile("/usr/lib/ufw/ufw-init", "", 0o755, 0, 0)
	}
	firewalld := func(m *hostfs.MemFS) {
		unit(m, "firewalld.service")
		m.AddFile("/etc/firewalld/firewalld.conf", "DefaultZone=public\n", 0o644, 0, 0).
			AddFile("/usr/lib/firewalld/zones/public.xml", "<zone><service name=\"ssh\"/></zone>", 0o644, 0, 0)
	}
	keeps := func(m *hostfs.MemFS) {
		firewalld(m)
		m.AddFile("/etc/firewalld/firewalld.conf", "DefaultZone=public\nCleanupOnExit=no\n", 0o644, 0, 0)
	}
	nftables := func(m *hostfs.MemFS) { unit(m, "nftables.service") }
	persistent := func(m *hostfs.MemFS) { // Debian: iptables.service is an alias
		unit(m, "netfilter-persistent.service")
		m.AddSymlink("/etc/systemd/system/iptables.service", lib+"netfilter-persistent.service")
	}
	line := func(unit, state string) string { return unit + " loaded active " + state + " x\n" }
	e := builtinEngine(t)
	for name, tc := range map[string]struct {
		host            func(*hostfs.MemFS)
		active          string // of systemctl; "" when systemd does not run, "?" when it does not answer
		enabled, review engine.Status
		shows           string // of the review: one of its lines, or one that it must not have ("!")
	}{
		"firewalld runs":                         {firewalld, line("firewalld.service", "running"), pass, none, ""},
		"firewalld is stopped":                   {firewalld, line("dbus.service", "running"), fail, none, ""},
		"firewalld failed to start":              {firewalld, line("dbus.service", "running") + "● firewalld.service loaded failed failed x\n", fail, none, ""},
		"firewalld, no systemd running":          {firewalld, "", pass, none, ""},
		"firewalld, systemctl fails":             {firewalld, "?", unsure, none, ""},
		"firewalld is stopped, its rules stay":   {keeps, line("dbus.service", "running"), pass, manual, "CleanupOnExit=no"},
		"firewalld that would leave them runs":   {keeps, line("firewalld.service", "running"), pass, none, ""},
		"firewalld leaves them, systemctl fails": {keeps, "?", pass, unsure, ""},
		"ufw, systemctl fails":                   {ufw, "?", pass, unsure, ""},
		"ufw is active":                          {ufw, line("ufw.service", "exited"), pass, none, ""},
		"ufw is not active":                      {ufw, line("dbus.service", "running"), pass, manual, "ufw.service is not active"},
		"ufw, no systemd running":                {ufw, "", pass, none, ""},
		"nftables is active":                     {nftables, line("nftables.service", "exited"), pass, manual, "!not active"},
		"nftables is not active":                 {nftables, line("dbus.service", "running"), pass, manual, "nftables.service, which is not active"},
		"nftables, no systemd running":           {nftables, "", pass, manual, "!not active"},
		"netfilter-persistent and its name":      {persistent, line("netfilter-persistent.service", "exited"), pass, manual, "!not active"},
	} {
		t.Run(name, func(t *testing.T) {
			m := hostfs.NewMemFS().AddFile("/etc/os-release", "ID=debian\nVERSION_ID=12\n", 0o644, 0, 0)
			tc.host(m)
			runner := hostfs.RecordedRunner{"systemctl list-units": {Stdout: tc.active}}
			if tc.active != "" {
				m.AddDir("/run/systemd/system", 0o755, 0, 0)
			}
			if tc.active == "?" {
				runner["systemctl list-units"] = hostfs.Recorded{ExitCode: 1}
			}
			got := scanChecks(t, e, hostfs.NewTestHost(m, runner, true))
			enabled, review := got["firewall.enabled"], got["firewall.review-rules"]
			if enabled.Status != tc.enabled || review.Status != tc.review {
				t.Errorf("enabled %s (%s), review %s (%s); want %s, %s", enabled.Status, enabled.Reason, review.Status, review.Reason, tc.enabled, tc.review)
			}
			if enabled.Status == fail && !slices.ContainsFunc(enabled.Evidence, func(ev engine.Evidence) bool {
				return ev.Text == `services.active["firewalld.service"]: not set`
			}) {
				t.Errorf("the evidence does not say that firewalld does not run: %v", enabled.Evidence)
			}
			var lines []string
			for _, ev := range review.Evidence {
				lines = append(lines, ev.Text)
			}
			want, absent := strings.CutPrefix(tc.shows, "!")
			if all := strings.Join(lines, "\n"); strings.Contains(all, want) == absent && tc.shows != "" {
				t.Errorf("the review shows %q, want %s", all, tc.shows)
			}
			// The same files under --root have no state.
			if c := scanChecks(t, e, hostfs.NewTestHost(m, nil, false)); c["firewall.enabled"].Status != pass {
				t.Errorf("--root: %s (%s)", c["firewall.enabled"].Status, c["firewall.enabled"].Reason)
			}
		})
	}
}
