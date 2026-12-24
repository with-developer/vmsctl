package collect

import (
	"io/fs"
	"slices"
	"strings"
	"testing"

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

// ufw-init and ufw-init-functions end with an error when one of the first two is not there or is empty ([ -s ]). `apt-get remove ufw`
// leaves both, and the link that enables the unit.
func TestUfwMissingFile(t *testing.T) {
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
