package hostfs

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
)

func bindMem(files map[string]string) *MemFS {
	m := NewMemFS()
	for name, text := range files {
		m.AddFile(name, text, 0o644, 0, 0)
	}
	return m
}

func readBind(t *testing.T, files map[string]string) *BindConfig {
	t.Helper()
	cfg, err := ReadBindConfig(bindMem(files), BindServer{})
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func zoneOf(t *testing.T, cfg *BindConfig, name string) BindZone {
	t.Helper()
	for _, z := range cfg.Zones {
		if z.Name == name {
			return z
		}
	}
	t.Fatalf("no zone %s in %+v", name, cfg.Zones)
	return BindZone{}
}

func TestBindTransfer(t *testing.T) {
	tests := []struct {
		name, conf, want string
	}{
		{"nothing sets it", `zone "a" { type master; file "a"; };`, ""},
		{"none", `zone "a" { type master; allow-transfer { none; }; };`, "none"},
		{"an empty list", `zone "a" { type master; allow-transfer { }; };`, "none"},
		{"addresses", `zone "a" { type master; allow-transfer { 192.0.2.1; 10.0.0.0/8; }; };`, "restricted"},
		{"a key", `zone "a" { type master; allow-transfer { key xfer; }; };`, "restricted"},
		{"any", `zone "a" { type master; allow-transfer { any; }; };`, "any"},
		{"any after a negation", `zone "a" { type master; allow-transfer { !10.0.0.0/8; any; }; };`, "any"},
		{"the whole address space", `zone "a" { type master; allow-transfer { 0.0.0.0/0; }; };`, "any"},
		{"an acl", `acl "slaves" { 192.0.2.1; }; zone "a" { type master; allow-transfer { slaves; }; };`, "restricted"},
		{"an acl that is any", `acl "world" { any; }; zone "a" { type master; allow-transfer { world; }; };`, "any"},
		{"an acl of an acl that is any", `acl "x" { any; }; acl "y" { x; }; zone "a" { type master; allow-transfer { y; }; };`, "any"},
		{"the global option", `options { allow-transfer { 192.0.2.1; }; }; zone "a" { type master; };`, "restricted"},
		{"the zone overrides the option", `options { allow-transfer { none; }; }; zone "a" { type master; allow-transfer { any; }; };`, "any"},
		{"a secondary zone", `zone "a" { type secondary; allow-transfer { any; }; masters { 192.0.2.1; }; };`, "any"},
		{"a mirror zone has its own only", `options { allow-transfer { any; }; }; zone "a" { type mirror; };`, "none"},
		{"a mirror zone", `zone "a" { type mirror; allow-transfer { any; }; };`, "any"},
		{"keywords in another case", `Options { Allow-Transfer { None; }; }; ZONE "a" { TYPE master; };`, "none"},
		{"an acl in another case", `ACL World { ANY; }; zone "a" { type master; allow-transfer { world; }; };`, "any"},
		{"comments of three kinds", "// c\n# c\n/* c\n c */ zone \"a\" { type master; /* x */ allow-transfer { none; }; // y\n };", "none"},
		{"the last option wins", `zone "a" { type master; allow-transfer { any; }; allow-transfer { none; }; };`, "none"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := readBind(t, map[string]string{"/etc/named.conf": tt.conf})
			if len(cfg.Skipped) != 0 {
				t.Fatalf("skipped %v", cfg.Skipped)
			}
			if got := zoneOf(t, cfg, "a").Transfer; got != tt.want {
				t.Errorf("transfer = %s, want %s", got, tt.want)
			}
		})
	}
}

func TestBindUpdate(t *testing.T) {
	tests := []struct {
		name, zone, want string
	}{
		{"the default is none", `type master;`, "none"},
		{"none", `type master; allow-update { none; };`, "none"},
		{"addresses", `type master; allow-update { 192.0.2.1; };`, "restricted"},
		{"a key", `type master; allow-update { key dhcp; };`, "restricted"},
		{"any", `type master; allow-update { any; };`, "any"},
		{"an update policy", `type master; update-policy { grant dhcp-key zonesub any; };`, "restricted"},
		{"a secondary is never updated", `type slave; allow-update { any; };`, "none"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := readBind(t, map[string]string{"/etc/named.conf": `zone "a" { ` + tt.zone + ` };`})
			if got := zoneOf(t, cfg, "a").Update; got != tt.want {
				t.Errorf("update = %s, want %s", got, tt.want)
			}
		})
	}
}

func TestBindViewsAndKinds(t *testing.T) {
	cfg := readBind(t, map[string]string{"/etc/named.conf": `
options { allow-transfer { any; }; };
view "internal" {
  allow-transfer { 10.0.0.0/8; };
  zone "corp.example" { type master; };
  zone "open.example" { type master; allow-transfer { any; }; };
};
view "external" { zone "corp.example" { type master; }; };
zone "." { type hint; };
zone "fwd.example" { type forward; forwarders { 192.0.2.1; }; };
`})
	if len(cfg.Zones) != 3 {
		t.Fatalf("zones %+v", cfg.Zones)
	}
	if z := cfg.Zones[0]; z.View != "internal" || z.Transfer != "restricted" {
		t.Errorf("view option: %+v", z)
	}
	if z := cfg.Zones[1]; z.Transfer != "any" {
		t.Errorf("zone over view: %+v", z)
	}
	if z := cfg.Zones[2]; z.View != "external" || z.Transfer != "any" {
		t.Errorf("a view without its own option uses the global one: %+v", z)
	}
}

func TestBindIncludesAndLocalZones(t *testing.T) {
	cfg := readBind(t, map[string]string{
		"/etc/bind/named.conf": "include \"/etc/bind/zones.conf\";\nzone \"localhost\" { type master; file \"/etc/bind/db.local\"; };\n",
		"/etc/bind/zones.conf": "zone \"Example.COM.\" { type master; allow-transfer { none; }; };\n",
	})
	if len(cfg.Skipped) != 0 || len(cfg.Zones) != 2 {
		t.Fatalf("zones %+v, skipped %v", cfg.Zones, cfg.Skipped)
	}
	if z := zoneOf(t, cfg, "example.com"); z.Local || z.Transfer != "none" {
		t.Errorf("%+v", z)
	}
	if z := zoneOf(t, cfg, "localhost"); !z.Local {
		t.Errorf("%+v", z)
	}
}

// A quoted string may span lines: the trust anchors of EL7's named.root.key do.
func TestBindMultiLineString(t *testing.T) {
	cfg := readBind(t, map[string]string{
		"/etc/named.conf":     "include \"/etc/named.root.key\";\nzone \"a\" { type master; allow-transfer { none; }; };\n",
		"/etc/named.root.key": "managed-keys {\n  . initial-key 257 3 8 \"AwEAAagAIKlVZrpC\n     FVQUTf6v58fLjwBd\n     QxA+Uk1ihz0=\";\n};\n",
	})
	if len(cfg.Skipped) != 0 || len(cfg.Zones) != 1 || cfg.Zones[0].Transfer != "none" || !strings.HasSuffix(cfg.Zones[0].Where, "named.conf:2") {
		t.Errorf("zones %+v, skipped %v", cfg.Zones, cfg.Skipped)
	}
}

// Only a key or a secret may continue over lines; a stray quote elsewhere is an error at its own line,
// and an escaped newline still counts as a line.
func TestBindStringsAcrossLines(t *testing.T) {
	stray := readBind(t, map[string]string{"/etc/named.conf": "zone \"a\" { type master; allow-transfer { \"none; }; };\nzone \"b\" { type master; allow-transfer { none; }; };\n"})
	if len(stray.Skipped) != 1 || !strings.Contains(stray.Skipped[0], "named.conf:1: unterminated string") {
		t.Errorf("skipped %v", stray.Skipped)
	}
	eof := readBind(t, map[string]string{"/etc/named.conf": "key k {\n secret \"abc\n def\n"})
	if len(eof.Skipped) != 1 || !strings.Contains(eof.Skipped[0], "named.conf:2: unterminated string") {
		t.Errorf("skipped %v", eof.Skipped)
	}
	escaped := readBind(t, map[string]string{"/etc/named.conf": "key k { secret \"abc\\\ndef\"; };\nzone \"a\" { type master; };\n"})
	if len(escaped.Skipped) != 0 || len(escaped.Zones) != 1 || !strings.HasSuffix(escaped.Zones[0].Where, "named.conf:3") {
		t.Errorf("zones %+v, skipped %v", escaped.Zones, escaped.Skipped)
	}
	long := readBind(t, map[string]string{"/etc/named.conf": "key k { secret \"" + strings.Repeat("a", 5000) + "\"; };\n"})
	if len(long.Skipped) != 1 {
		t.Errorf("skipped %v", long.Skipped)
	}
}

func TestBindMoreForms(t *testing.T) {
	tests := []struct {
		name, conf, transfer, update string
	}{
		{"transfer over TLS", `zone "a" { type master; allow-transfer port 853 transport tls { 192.0.2.1; }; };`, "restricted", "none"},
		{"update-policy local", `zone "a" { type master; update-policy local; };`, "", "restricted"},
		{"an acl defined in a view", `view "v" { acl world { any; }; zone "a" { type master; allow-transfer { world; }; }; };`, "any", "none"},
		{"a negated nested list grants nothing", `zone "a" { type master; allow-transfer { !{ any; }; }; };`, "none", "none"},
		{"a negated key", `zone "a" { type master; allow-transfer { ! key k; 192.0.2.1; }; };`, "restricted", "none"},
		{"geoip", `zone "a" { type master; allow-transfer { geoip country US; }; };`, "restricted", "none"},
		{"a nested list", `zone "a" { type master; allow-transfer { { 192.0.2.1; }; }; };`, "restricted", "none"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := readBind(t, map[string]string{"/etc/named.conf": tt.conf})
			if len(cfg.Skipped) != 0 {
				t.Fatalf("skipped %v", cfg.Skipped)
			}
			if z := zoneOf(t, cfg, "a"); z.Transfer != tt.transfer || z.Update != tt.update {
				t.Errorf("transfer %s update %s, want %s and %s", z.Transfer, z.Update, tt.transfer, tt.update)
			}
		})
	}
}

// The same file included in two views is read twice; only a cycle is cut.
func TestBindRepeatedIncludes(t *testing.T) {
	cfg := readBind(t, map[string]string{
		"/etc/named.conf":   `view "internal" { include "/etc/zones.common"; }; view "external" { include "/etc/zones.common"; };`,
		"/etc/zones.common": `zone "shared.example" { type master; allow-transfer { any; }; };`,
	})
	if len(cfg.Zones) != 2 || cfg.Zones[0].View != "internal" || cfg.Zones[1].View != "external" || len(cfg.Skipped) != 0 {
		t.Errorf("zones %+v, skipped %v", cfg.Zones, cfg.Skipped)
	}
}

// A path without a leading slash is in the working directory, and after the options name another directory, in that one: not next to
// the file that has the line (seen with BIND 9.18).
func TestBindRelativeInclude(t *testing.T) {
	files := map[string]string{
		"/etc/bind/named.conf": `include "rel"; options { directory "/var/cache/bind"; }; include "rel"; include "sub/rel";`,
		"/etc/bind/rel":        `zone "wrong" { type master; };`,
		"/srv/rel":             `zone "first" { type master; };`,
		"/var/cache/bind/rel":  `zone "second" { type master; };`,
	}
	files["/var/cache/bind/sub/rel"] = `zone "third" { type master; };`
	cfg, err := ReadBindConfig(bindMem(files), BindServer{Dir: "/srv"})
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, z := range cfg.Zones {
		names = append(names, z.Name)
	}
	if strings.Join(names, " ") != "first second third" || len(cfg.Skipped) != 0 {
		t.Errorf("zones %v, skipped %v", names, cfg.Skipped)
	}
}

// BIND loads one named.conf: with two, the first is read and the result says it cannot tell.
func TestBindTwoConfigurations(t *testing.T) {
	cfg := readBind(t, map[string]string{
		"/etc/bind/named.conf": `zone "real.example" { type master; };`,
		"/etc/named.conf":      `options { allow-transfer { none; }; }; zone "stale.example" { type master; };`,
	})
	if len(cfg.Zones) != 1 || cfg.Zones[0].Name != "real.example" || cfg.Zones[0].Transfer != "" {
		t.Errorf("zones %+v", cfg.Zones)
	}
	if len(cfg.Skipped) != 1 || !strings.Contains(cfg.Skipped[0], "both") {
		t.Errorf("skipped %v", cfg.Skipped)
	}
}

// An acl that is not defined cannot be judged: the config is reported incomplete.
func TestBindUnknownACL(t *testing.T) {
	cfg := readBind(t, map[string]string{"/etc/named.conf": `zone "a" { type master; allow-transfer { nowhere; }; };`})
	if len(cfg.Skipped) != 1 || cfg.Skipped[0] != "/etc/named.conf:1: an acl that is not defined" {
		t.Errorf("skipped %v", cfg.Skipped)
	}
}

// The zones of the host itself are exempt only with the files the packages ship.
func TestBindLocalZoneNeedsItsStockFile(t *testing.T) {
	cfg := readBind(t, map[string]string{"/etc/named.conf": `
zone "localhost" { type master; file "/etc/bind/db.local"; };
zone "0.in-addr.arpa" { type master; file "internal-reverse.db"; };
zone "localdomain" { type master; file "db.local"; };`})
	want := map[string]bool{"localhost": true, "0.in-addr.arpa": false, "localdomain": false}
	for _, z := range cfg.Zones {
		if z.Local != want[z.Name] {
			t.Errorf("%s Local = %v, want %v", z.Name, z.Local, want[z.Name])
		}
	}
}

func TestBindIncompleteConfigurations(t *testing.T) {
	for name, conf := range map[string]string{
		"a missing include":       `include "/etc/bind/none.conf"; zone "a" { type master; };`,
		"unbalanced braces":       `zone "a" { type master;`,
		"an unterminated string":  `zone "a { type master; };`,
		"an unterminated comment": `/* zone "a" { type master; };`,
	} {
		t.Run(name, func(t *testing.T) {
			cfg := readBind(t, map[string]string{"/etc/named.conf": conf})
			if len(cfg.Skipped) == 0 {
				t.Error("the configuration must be reported incomplete")
			}
		})
	}
}

// A TSIG key is a secret: nothing of a key statement is kept.
func TestBindKeepsNoSecret(t *testing.T) {
	cfg := readBind(t, map[string]string{"/etc/named.conf": `key "xfer" { algorithm hmac-sha256; secret "Sup3r-Secret-Tsig=="; };
zone "a" { type master; allow-transfer { key xfer; }; };`})
	if got := zoneOf(t, cfg, "a"); got.Transfer != "restricted" {
		t.Errorf("%+v", got)
	}
	if strings.Contains(strings.Join(append([]string{}, cfg.Skipped...), " "), "Sup3r") {
		t.Error("a secret was reported")
	}
}

func TestBindFilesAreDenied(t *testing.T) {
	files := []string{"/etc/bind/named.conf", "/etc/bind/rndc.key", "/etc/bind/rndc.conf", "/etc/rndc.key", "/etc/rndc.conf",
		"/etc/named.conf", "/etc/bind/named.conf.local", "/var/named/chroot/etc/named.conf", "/var/named/chroot/etc/rndc.key",
		"/etc/named/site.conf", "/usr/local/etc/named.conf", "/usr/local/etc/rndc.key", "/var/lib/named/etc/bind/named.conf.options", "/var/named/dhcp.key"}
	m := NewMemFS()
	for _, name := range files {
		m.AddFile(name, "x", 0o644, 0, 0)
	}
	for _, name := range files {
		if _, err := m.ReadFile(name); !errors.Is(err, ErrDenied) {
			t.Errorf("ReadFile(%s) err = %v, want ErrDenied", name, err)
		}
	}
}

func TestBindNoConfiguration(t *testing.T) {
	if cfg := readBind(t, map[string]string{"/etc/hostname": "x"}); cfg.Present || len(cfg.Zones) != 0 {
		t.Errorf("%+v", cfg)
	}
}

func FuzzBindConfig(f *testing.F) {
	f.Add(`options { allow-transfer { none; }; }; zone "a" { type master; allow-update { key k; }; }; acl x { any; }; include "/etc/named.conf";`)
	f.Add("zone \"a\" { { { { ; } } } ")
	f.Add(`options { directory "/d"; }; include "/*/[!a-c]*/../\\*.?"; include "*";`)
	f.Fuzz(func(_ *testing.T, text string) {
		files := map[string]string{"/etc/named.conf": text, "/d/a": text, "/d/b/x.c": `include "*";`}
		_, _ = ReadBindConfig(bindMem(files), BindServer{Patterns: takesPatterns})
	})
}

func TestBindIncludeOfASecretFileIsRefused(t *testing.T) {
	cfg := readBind(t, map[string]string{
		"/etc/named.conf":           "include \"/etc/ssh/ssh_host_rsa_key\";\nzone \"a\" { type master; };\n",
		"/etc/ssh/ssh_host_rsa_key": "zone \"x\" { type master; };\n",
	})
	if len(cfg.Zones) != 1 || len(cfg.Skipped) == 0 {
		t.Errorf("zones %+v, skipped %v", cfg.Zones, cfg.Skipped)
	}
}

// Only whether a second configuration exists matters; its statements are not used.
func TestBindSecondConfigurationIsNotRead(t *testing.T) {
	cfg := readBind(t, map[string]string{
		"/etc/bind/named.conf": "zone \"real\" { type master; };\n",
		"/etc/named.conf":      "include \"/etc/missing.conf\"; zone \"stale\" { type master; };\n",
	})
	if len(cfg.Zones) != 1 || len(cfg.Skipped) != 1 || !strings.Contains(cfg.Skipped[0], "both") {
		t.Errorf("zones %+v, skipped %v", cfg.Zones, cfg.Skipped)
	}
}

// Which zone, view or options sets a list, and whom a list lets in: every case was tried with BIND 9.18 (a transfer or an update of a client
// without a key), those of allow-update also with 9.11, 9.16 and 9.20.
func TestBindInheritanceAndLists(t *testing.T) {
	const zone = `zone "a" { type master; };`
	list := func(elements string) string {
		return `acl world { any; }; acl nobody { none; }; zone "a" { type master; allow-update { ` + elements + ` }; };`
	}
	tests := []struct {
		name, conf, want string
	}{
		{"options", `options { allow-update { any; }; }; ` + zone, "any"},
		{"a view", `view v { allow-update { any; }; ` + zone + ` };`, "any"},
		{"options, and none in the view", `options { allow-update { any; }; }; view v { allow-update { none; }; ` + zone + ` };`, "none"},
		{"none in options, and a view", `options { allow-update { none; }; }; view v { allow-update { any; }; ` + zone + ` };`, "any"},
		{"options, and a view without it", `options { allow-update { any; }; }; view v { ` + zone + ` };`, "any"},
		{"options, and none in the zone", `options { allow-update { any; }; }; zone "a" { type master; allow-update { none; }; };`, "none"},
		{"options, and a policy in the zone", `options { allow-update { any; }; }; zone "a" { type master; update-policy local; };`, "restricted"},
		{"the options come later", zone + ` options { allow-update { any; }; };`, "any"},
		{"options, for a secondary", `options { allow-update { any; }; }; zone "a" { type slave; };`, "none"},
		{"a secondary that passes updates on", `zone "a" { type slave; allow-update-forwarding { any; }; };`, "any"},
		{"passed on by the options", `options { allow-update-forwarding { any; }; }; zone "a" { type secondary; };`, "any"},
		{"passed on for some", `zone "a" { type slave; allow-update-forwarding { 192.0.2.1; }; };`, "restricted"},
		{"options, for a primary that passes nothing on", `options { allow-update-forwarding { any; }; }; ` + zone, "none"},
		{"an unknown case", `zone "a" { type PRIMARY; ALLOW-UPDATE { Any; }; };`, "any"},
		{"!none is any", list("!none;"), "any"},
		{"!any before any", list("!any; any;"), "none"},
		{"none before any", list("none; any;"), "none"},
		{"some before none", list("192.0.2.1; none; any;"), "restricted"},
		{"a key before none", list("key k; none; any;"), "restricted"},
		{"any before none", list("world; none;"), "any"},
		{"not any, by an acl", list("!world; any;"), "none"},
		{"not any, by a list", list("!{ any; }; any;"), "none"},
		{"not everybody else", list("!{ !10.0.0.0/8; any; }; any;"), "none"},
		{"an acl of nobody", list("nobody; any;"), "any"},
		{"not an acl of nobody", list("!nobody; any;"), "any"},
		{"only not an acl of nobody", list("!nobody;"), "none"},
		{"a list of nobody", list("{ none; }; any;"), "any"},
		{"not a key", list("!key k; any;"), "any"},
		{"a short network", list("!10/8; 192.168/16; 172.16.1;"), "restricted"},
		{"every address, short", list("0/0;"), "any"},
		{"every address, in two halves", list("0.0.0.0/1; 128.0.0.0/1;"), "any"},
		{"every address, in quarters", list("0.0.0.0/2; 64.0.0.0/2; 128.0.0.0/2; 192.0.0.0/2;"), "any"},
		{"every IPv6 address of the internet", list("2000::/3;"), "any"},
		{"no address by quarters", list("!0/2; !64/2; !128/2; !192/2; !::/0; any;"), "none"},
		{"private addresses", list("10.0.0.0/8; fc00::/7; fe80::/10;"), "restricted"},
		{"half of the addresses", list("128.0.0.0/1;"), "any"},
		{"not every IPv4 address, and then any", list("!0.0.0.0/0; any;"), "any"},
		{"the same by an acl", `acl v4 { 0.0.0.0/0; }; ` + list("!v4; any;"), "any"},
		{"the same by a list", list("!{ 0.0.0.0/0; }; any;"), "any"},
		{"not half of the addresses", `acl half { 0.0.0.0/1; }; ` + list("!half; any;"), "any"},
		{"not the rest of the addresses", list("!{ !0.0.0.0/0; any; }; any;"), "any"},
		{"no address by family", list("!0/0; !::/0; any;"), "none"},
		{"no address by halves", list("!{ 0.0.0.0/1; 128.0.0.0/1; }; !::/1; !8000::/1; any;"), "none"},
		{"only not every IPv6 address", list("!::/0; any;"), "any"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := readBind(t, map[string]string{"/etc/named.conf": tt.conf})
			if got := zoneOf(t, cfg, "a").Update; got != tt.want || len(cfg.Skipped) != 0 {
				t.Errorf("update = %s, want %s; skipped %v", got, tt.want, cfg.Skipped)
			}
		})
	}
}

// How BIND splits an address match list into elements. Every case was tried on named 9.11, 9.16, 9.18 and 9.20, with a transfer and an update of a
// client without a key. An empty want is a list that named does not start with, so nothing is known of the zone.
func TestBindElements(t *testing.T) {
	tests := []struct{ acls, list, want string }{
		// A slash is a word of its own, so there may be anything between words around it.
		{"", "0.0.0.0 / 0;", "any"},
		{"", "0.0.0.0/ 0;", "any"},
		{"", "0.0.0.0 /0;", "any"},
		{"", "0 / 0;", "any"},
		{"", ":: / 0;", "any"},
		{"", "::\n/\n\t0;", "any"},
		{"", "0.0.0.0# c\n/ /* c */ 0 // c\n;", "any"},
		{"", "0.0.0.0/# c\n0;", "any"},
		{"", "{ 0.0.0.0 / 0; };", "any"},
		{"", "! 0.0.0.0 / 0; any;", "any"}, // over IPv6
		{"", "! 0.0.0.0 / 0; ! :: / 0; any;", "none"},
		{"", "!{ 0.0.0.0 / 0; :: / 0; }; any;", "none"},
		{"", "10.0.0.0 / 8;", "restricted"},
		{"acl n { 0.0.0.0 / 0; };", "n;", "any"},
		{"acl n { 0.0.0.0 / 0; }; acl m { 10.0.0.1; n; };", "m;", "any"},
		// A string is the name of an acl, also when it looks like something else, except for those that are built in.
		{`acl "10.0.0.1" { any; };`, `"10.0.0.1";`, "any"},
		{`acl "10.0.0.1" { any; };`, `10.0.0.1;`, "restricted"},
		{`acl "0/0" { 10.0.0.1; };`, `"0/0";`, "restricted"},
		{`acl key { any; };`, `"key";`, "any"},
		{`acl "KEY" { any; };`, `"key";`, "any"},
		{`acl key { any; };`, `key k;`, "restricted"},
		{`acl "geoip" { any; };`, `"geoip";`, "any"},
		{`acl "!x" { any; }; acl x { none; };`, `"!x";`, "any"},
		{`acl "!" { any; };`, `"!";`, "any"},
		{`acl x { none; };`, `! "x"; any;`, "any"},
		{"", `"Any";`, "any"},
		{"", `"none"; any;`, "none"},
		{"", `"localhost";`, "restricted"},
		// What is no address is the name of an acl.
		{`acl 999 { any; };`, `999;`, "any"},
		{`acl 010 { any; };`, `010;`, "any"},
		{`acl 10.0.0.256 { any; };`, `10.0.0.256;`, "any"},
		{"", `"0.0.0.0/0";`, ""},
		{`acl x { any; };`, "x/0;", ""},
		{`acl x { any; };`, "10.0.0.1 x;", ""},
		{"", "10.0.0.1 any;", ""},
		{"", "10.0.0.1; any none;", ""},
		{"", `"any" / 0;`, ""},
		{"", "0.0.0.0/0 0;", ""},
		{"", "0.0.0.0/ / 0;", ""},
		{"", "10.0.0.1; !;", ""},
		{"", "!!any;", ""},
		{"", "!!10.0.0.1; any;", ""},
		{"", "key;", ""},
		{"", "10.0.0.1 { any; };", ""},
		{"", "{ none; } none;", ""},
		{"", "! { any; } any;", ""},
		{"", "10.0.0.1", ""},
		{"", "none; 10.0.0.1 any;", ""}, // also after an element that decides for everybody
		{"", "none; x;", ""},
		{"", "none; { !!any; };", ""},
		// BIND 9.11 takes the network that such an address is in, and only warns. Later versions do not start.
		{"", "192.168.10.5/24;", "restricted"},
		{"", "10.0.0.1/8;", "restricted"},
		{"", "7.7.7.7/0;", "any"},
		{"", "128.0.0.0/0;", "any"},
		{"", "1/1;", "any"},
		{"", "0.0.0.0/33;", ""},
		// Only the letters from A to Z have no case, and a name is bytes: these are two names in EUC-KR, and one that is no text at all.
		{"acl \"\xc1\xf6\xbb\xe7\" { any; }; acl \"\xba\xbb\xbb\xe7\" { 192.168/16; };", "\"\xc1\xf6\xbb\xe7\";", "any"},
		{"acl \xc1\xf6\xbb\xe7 { any; }; acl \xba\xbb\xbb\xe7 { 192.168/16; };", "\xc1\xf6\xbb\xe7;", "any"},
		{"acl \"\x81A\" { any; };", "\"\x81a\";", "any"},
		{`acl "é" { any; }; acl "É" { 192.168/16; };`, `"é";`, "any"},
		{`acl "É" { any; };`, `"é";`, ""},
		{`acl "10.0.0.0/33" { none; };`, "10.0.0.0/33;", ""},
		{`acl "x/0" { none; };`, "x/0;", ""},
		{"", "key a/b;", ""},
		{"", "geoip / 0;", ""},
	}
	for _, tt := range tests {
		zone := "type primary; allow-transfer { " + tt.list + " }; allow-update { " + tt.list + " }; };"
		for _, conf := range []string{
			tt.acls + ` zone "a" { ` + zone,
			tt.acls + ` view v { allow-transfer port 853 transport tls { ` + tt.list + " }; allow-update { " + tt.list + ` }; zone "a" { type primary; }; };`,
			tt.acls + " options { allow-transfer { " + tt.list + " }; allow-update { " + tt.list + ` }; }; zone "a" { type primary; };`,
		} {
			cfg := readBind(t, map[string]string{"/etc/named.conf": conf})
			switch z := zoneOf(t, cfg, "a"); {
			case tt.want == "" && len(cfg.Skipped) == 0:
				t.Errorf("%q: %s and %s, want a problem", conf, z.Transfer, z.Update)
			case tt.want != "" && (z.Transfer != tt.want || z.Update != tt.want || len(cfg.Skipped) != 0):
				t.Errorf("%q: %s and %s, want %s; skipped %v", conf, z.Transfer, z.Update, tt.want, cfg.Skipped)
			}
		}
	}
}

// BIND begins a comment in a word too: every case was tried with named-checkconf of BIND 9.16, 9.18 and 9.20. A comment of C after a word
// ends it, and the slash that closes the comment is read again, so BIND only starts when that begins another comment.
func TestBindCommentsInWords(t *testing.T) {
	for _, conf := range []string{
		"zone \"a\" { type primary# c\n; allow-transfer { any; }; };",
		"zone \"a\" { type primary// c\n; allow-transfer { any; }; };",
		"zone \"a\" { type primary; allow-transfer# { none; };\n{ any; }; };",
		"zone \"a\" { type primary; allow-transfer// { none; };\n{ any; }; };",
		"options# c\n{ allow-transfer { any; }; }; zone a# c\n{ type primary; };# end",
		"include# c\n\"/etc/more\";",
		"include \"/etc/more\"/* c */;",
		"zone \"a\"/* c */{ type primary; allow-transfer { !/* c */none; }; };",
		"zone \"a\" { type primary/* c\n } *//* d */ allow-transfer { none; };\n; allow-transfer { any; }; };",
	} {
		cfg := readBind(t, map[string]string{"/etc/named.conf": conf, "/etc/more": "zone \"a\" { type primary; allow-transfer { any; }; };"})
		if len(cfg.Zones) != 1 || cfg.Zones[0].Name != "a" || cfg.Zones[0].Transfer != "any" || len(cfg.Skipped) != 0 {
			t.Errorf("%q: %+v", conf, cfg)
		}
	}
	// A slash alone is part of a word, and a string has no comments.
	cfg := readBind(t, map[string]string{
		"/etc/named.conf": "acl n { 0.0.0.0/0#c\n; }; include \"/etc//x#y\"; zone \"b\" { type primary; allow-transfer { 10.0.0.0/8; 10.0.0.1//c\n; }; };",
		"/etc/x#y":        "zone \"a\" { type primary; allow-transfer { n; }; };",
	})
	if len(cfg.Zones) != 2 || cfg.Zones[0].Transfer != "any" || cfg.Zones[1].Transfer != "restricted" || len(cfg.Skipped) != 0 {
		t.Errorf("%+v", cfg)
	}
}

// A file with a long path and a problem in every line does not fill the memory: some problems are enough for the verdict.
func TestBindManyProblems(t *testing.T) {
	name := strings.Repeat("/"+strings.Repeat("d", 200), 18) + "/named.conf"
	for _, line := range []string{`include "[[:a:]]";`, `include "/nx/*";`, `include "/nx";`, `options { directory "/l/.."; };`, `zone a { type primary; allow-update { x%d; }; };`, `zone a { template x; };`} {
		var text strings.Builder
		for i := range 5000 {
			text.WriteString(strings.ReplaceAll(line, "%d", fmt.Sprint(i)) + "\n")
		}
		m := bindMem(map[string]string{name: text.String(), "/srv/s/x": ""}).AddSymlink("/l", "/srv/s")
		cfg, err := ReadBindConfig(m, BindServer{File: name, Patterns: takesPatterns})
		if err != nil {
			t.Fatal(err)
		}
		if n := len(cfg.Skipped); n < 2 || n > 2*(maxProblems+1) || !strings.Contains(cfg.Skipped[n-1], "more problems not shown") {
			t.Errorf("%s: %d problems, the last is %.80q", line, n, cfg.Skipped[max(n-1, 0)])
		}
	}
}

// The work on lists of lists is bounded: an image that nobody trusts can have any.
func TestBindManyNestedLists(t *testing.T) {
	var b strings.Builder
	for i := range 15 {
		next := fmt.Sprintf("a%d; ", i+1)
		fmt.Fprintf(&b, "acl a%d { %s };\n", i, strings.Repeat(next, 200))
	}
	b.WriteString(`acl a15 { 192.0.2.1; }; acl loop { loop; any; }; zone "a" { type master; allow-update { a0; }; allow-transfer { loop; }; };`)
	cfg := readBind(t, map[string]string{"/etc/named.conf": b.String()})
	if z := zoneOf(t, cfg, "a"); z.Update != "restricted" || z.Transfer != "any" {
		t.Errorf("%+v", z)
	}
}

// A zone of BIND 9.21 can take its options from a template, which is not read.
func TestBindZoneTemplate(t *testing.T) {
	cfg := readBind(t, map[string]string{"/etc/named.conf": `template t { allow-update { any; }; }; zone "a" { type primary; template t; };`})
	if len(cfg.Skipped) != 1 {
		t.Errorf("skipped %v", cfg.Skipped)
	}
}

func TestBindServerFiles(t *testing.T) {
	zone := func(name string) string { return `zone "` + name + `" { type master; };` }
	tests := []struct {
		name   string
		files  map[string]string
		links  map[string]string
		server BindServer
		want   string // the zones, "-" without a configuration
		skip   string
	}{
		{"another file", map[string]string{"/etc/named.conf": zone("usual"), "/srv/dns.conf": zone("other")}, nil, BindServer{File: "/srv/dns.conf"}, "other", ""},
		{"another file that is missing", map[string]string{"/etc/named.conf": zone("usual")}, nil, BindServer{File: "/srv/dns.conf"}, "-", ""},
		{"built from source", map[string]string{"/usr/local/etc/named.conf": zone("own")}, nil, BindServer{Prefixes: []string{"/usr/local"}}, "own", ""},
		{"built from source, and the usual one", map[string]string{"/usr/local/etc/named.conf": zone("own"), "/etc/named.conf": zone("usual")}, nil, BindServer{Prefixes: []string{"/usr/local"}}, "usual", "both /etc/named.conf and /usr/local/etc/named.conf exist"},
		{"a link to the usual one", map[string]string{"/etc/bind/named.conf": zone("usual")}, map[string]string{"/etc/named.conf": "bind/named.conf"}, BindServer{}, "usual", ""},
		{"a link from the usual one", map[string]string{"/etc/named.conf": zone("usual")}, map[string]string{"/etc/bind": "/srv/bind", "/srv/bind/named.conf": "/etc/named.conf"}, BindServer{}, "usual", ""},
		{"a new root", map[string]string{"/etc/named.conf": zone("host"), "/jail/etc/named.conf": `include "/etc/more";`, "/jail/etc/more": zone("jail"), "/etc/more": zone("wrong")}, nil, BindServer{Root: "/jail"}, "jail", ""},
		{"a link in the new root", map[string]string{"/srv/conf": zone("wrong"), "/jail/srv/conf": zone("jail")}, map[string]string{"/jail/etc/named.conf": "/srv/conf"}, BindServer{Root: "/jail"}, "jail", ""},
		{"links in the new root", map[string]string{"/srv/dns/named.conf": zone("wrong"), "/jail/srv/dns/named.conf": zone("jail")},
			map[string]string{"/jail/etc/bind": "../../../etc/dns", "/jail/etc/dns": "/srv/dns"}, BindServer{Root: "/jail"}, "jail", ""},
		{"a loop of links in the new root", nil, map[string]string{"/jail/etc/named.conf": "/etc/named.conf"}, BindServer{Root: "/jail", File: "/etc/named.conf"}, "", "too many links"},
		{"a file of the new root, and a mount of it", map[string]string{"/etc/named.conf": zone("host"), "/jail/etc/named.conf": zone("jail")}, nil, BindServer{Root: "/jail", Mounted: []string{"/etc/named.conf"}}, "jail", ""},
		{"an empty file of the new root, and a mount of it", map[string]string{"/etc/named.conf": zone("host"), "/jail/etc/named.conf": ""}, nil, BindServer{Root: "/jail", Mounted: []string{"/etc/named.conf"}}, "host", ""},
		{"mounts that are not there yet", map[string]string{"/etc/named.conf": `include "/etc/named/a.conf"; include "/etc/other";`, "/etc/named/a.conf": zone("a"), "/etc/other": zone("wrong")}, nil,
			BindServer{Root: "/jail", Mounted: []string{"/etc/named.conf", "/etc/named"}}, "a", "/etc/named.conf:1: the file that is included does not exist"},
		{"a directory of the new root that is not empty", map[string]string{"/etc/named/a.conf": zone("wrong"), "/jail/etc/named/b.conf": zone("b")}, nil,
			BindServer{Root: "/jail", Mounted: []string{"/etc/named"}, File: "/etc/named/a.conf"}, "-", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := bindMem(tt.files)
			for name, target := range tt.links {
				m.AddSymlink(name, target)
			}
			cfg, err := ReadBindConfig(m, tt.server)
			if err != nil {
				if tt.skip == "" || !strings.Contains(err.Error(), tt.skip) {
					t.Errorf("err %v", err)
				}
				return
			}
			got := "-"
			if cfg.Present {
				var names []string
				for _, z := range cfg.Zones {
					names = append(names, z.Name)
				}
				got = strings.Join(names, " ")
			}
			if skipped := strings.Join(cfg.Skipped, "; "); got != tt.want || !strings.Contains(skipped, tt.skip) || tt.skip == "" && skipped != "" {
				t.Errorf("zones %q, skipped %q; want %q, %q", got, skipped, tt.want, tt.skip)
			}
		})
	}
}

// BIND's own files, and no other secret, can be read by the parser: not through a link either.
func TestBindReadsNoOtherSecret(t *testing.T) {
	m := bindMem(map[string]string{
		"/etc/shadow":                 "zone \"leak\" { type master; };",
		"/etc/ssl/private/server.key": "zone \"leak\" { type master; };",
		"/jail/etc/bind/ok.key":       "key k { secret \"PLANTED\"; };",
		"/jail/etc/named.conf":        `include "/etc/bind/ok.key"; include "/etc/bind/a.key"; include "/etc/bind/named.conf.b"; include "/etc/shadow"; zone "a" { type master; };`,
		"/jail/etc/shadow":            "zone \"leak\" { type master; };",
	}).AddSymlink("/jail/etc/bind/a.key", "../../../etc/ssl/private/server.key").AddSymlink("/jail/etc/bind/named.conf.b", "/etc/shadow")
	cfg, err := ReadBindConfig(m, BindServer{Root: "/jail"})
	if err != nil || len(cfg.Zones) != 1 || len(cfg.Skipped) != 3 {
		t.Errorf("%+v, %v", cfg, err)
	}
	m = bindMem(map[string]string{"/etc/shadow": "zone \"leak\" { type master; };"}).AddSymlink("/etc/named.conf", "/etc/shadow")
	if _, err := ReadBindConfig(m, BindServer{}); !errors.Is(err, ErrDenied) {
		t.Errorf("err %v", err)
	}
}

// What is in the wrong place can be a secret: no problem says any text of a file.
func TestBindProblemsHoldNoText(t *testing.T) {
	for _, conf := range []string{
		`zone "a" { type master; allow-update { PLANTED; "PLANTED"; !PLANTED; }; };`,
		`zone "a" { type master; allow-update { 10.0.0.1 PLANTED; }; };`, `zone "a" { type master; allow-update { PLANTED / 8; }; };`,
		`zone "a" { type master; allow-update { 10.0.0.0 / PLANTED; }; };`, `zone "a" { type master; allow-update { !!PLANTED; }; };`,
		`zone "a" { type master; allow-update { key k "PLANTED"; }; };`, `zone "a" { type master; allow-update { "x" "PLANTED"; }; };`,
		`key k { secret PLANTED`, `key k { secret "PLANTED`, "key k { secret \"PLANTED\n\n", `secret "PLANTED"; } }`, `zone "a" { type master; template PLANTED; };`,
		`include PLANTED;`, `include "/etc/bind/PLANTED.key";`, `include "/etc/ssl/private/PLANTED";`,
	} {
		cfg := readBind(t, map[string]string{"/etc/named.conf": conf, "/etc/ssl/private/PLANTED": "x"})
		if text := fmt.Sprintf("%+v", cfg); strings.Contains(text, "PLANTED") || len(cfg.Skipped) == 0 {
			t.Errorf("%s: %s", conf, text)
		}
	}
}

func TestWideNetwork(t *testing.T) {
	for network, want := range map[string]bool{
		"0/0": true, "0.0.0.0/0": true, "0.0.0.0/00": true, "10.0.0.0/0": true, "::/0": true, "0.0.0.0/1": true, "128.0.0.0/1": true,
		"2000::/3": true, "10.0.0.0/8": false, "0.0.0.0/4": false, "fc00::/7": false, "0.0.0.0": false, "::": false, "10/0": false,
		"example.org/0": false, "": false, "/0": false, "0.0.0.0/x": false,
	} {
		if got := WideNetwork(network); got != want {
			t.Errorf("WideNetwork(%q) = %v, want %v", network, got, want)
		}
	}
}

// Every case was tried with named-checkconf of BIND 9.18 and 9.20. The zones are in the order in which BIND reads them, the last file first.
func TestBindIncludePatterns(t *testing.T) {
	zone := func(name string) string { return `zone "` + name + `" { type master; };` }
	tests := []struct {
		name  string
		conf  string
		files string            // "name=zone" or "name", below /d, for a file with the zone, or that zone
		more  map[string]string // other files
		links map[string]string
		want  string
		skip  string
	}{
		{"the last name first", zone("first") + `include "/d/*.conf";` + zone("last"), "a.conf b.conf c.conf B.conf other", nil, nil, "first c.conf b.conf a.conf B.conf last", ""},
		{"a name with a dot in front", `include "/d/*";`, "a .b", nil, nil, "a", ""},
		{"a pattern with a dot in front", `include "/d/.*b";`, "a .b", nil, nil, ".b", ""},
		{"the directory itself", `include "/d/.*";`, "a .b", nil, nil, ".b", "/etc/named.conf:1: /d/.., which matches the include, cannot be read: not a regular file"},
		{"a directory with a pattern", `include "/d/*/z";`, "a/z b/z a-b/z file c/other", nil, nil, "b/z a/z a-b/z", ""},
		{"a link to a directory", `include "/d/*/z";`, "a/z", nil, map[string]string{"/d/l": "a"}, "a/z a/z", ""},
		{"a link to a file", `include "/d/*.conf";`, "a.conf x", nil, map[string]string{"/d/l.conf": "x"}, "x a.conf", ""},
		{"no match", `include "/d/*.conf";` + zone("z"), "a", nil, nil, "z", "/etc/named.conf:1: no file matches the include"},
		{"no directory", `include "/none/*.conf";` + zone("z"), "a", nil, nil, "z", "/etc/named.conf:1: no file matches the include"},
		{"a directory that matches", `include "/d/*.conf";`, "a.conf m.conf/x", nil, nil, "a.conf", "/d/m.conf, which matches the include, cannot be read: not a regular file"},
		{"a link to nothing", `include "/d/*.conf";`, "a.conf", nil, map[string]string{"/d/m.conf": "/none"}, "", "a symbolic link leads to a file that does not exist"},
		{"a link to nothing for a directory", `include "/d/*/z";`, "a/z", nil, map[string]string{"/d/m": "/none"}, "", "a symbolic link leads to a file that does not exist"},
		{"a directory that anybody may have linked", `include "/d/l/*";`, "a/z", nil, map[string]string{"/d/l": "/tmp/l", "/tmp/l": "/d/a"}, "", "symbolic link not owned by root"},
		{"braces are no pattern", `include "/d/{a,b}*";`, "a b {a,b}c", nil, nil, "{a,b}c", ""},
		{"a class", `include "/d/[a-c1].conf";`, "a.conf b.conf d.conf 1.conf [a-c1].conf", nil, nil, "b.conf a.conf 1.conf", ""},
		{"not a class", `include "/d/[!a-c].conf";`, "a.conf d.conf", nil, nil, "d.conf", ""},
		{"not a class, the other way", `include "/d/[^a-c].conf";`, "a.conf d.conf", nil, nil, "d.conf", ""},
		{"a class by name", `include "/d/[[:alpha:]].conf";`, "a.conf", nil, nil, "", "a pattern that vmsctl does not know"},
		{"a bracket that is not closed", `include "/d/[a"; include "/d/x[*";`, "[a x[b xb", nil, nil, "[a x[b", ""},
		{"two brackets that are not closed", `include "/d/[[*";`, "[[a", nil, nil, "", "a pattern that vmsctl does not know"},
		{"the file itself", `include "/etc/*.conf";` + zone("z"), "", nil, nil, "z", "/etc/named.conf: the file includes itself"},
		{"files that include each other", `include "/d/a";`, "", map[string]string{"/d/a": `include "/d/[b]";`, "/d/b": `include "/d/a";` + zone("z")}, nil, "z", "/d/a: the file includes itself"},
		{"options that go up from a link", `options { directory "/d/l/.."; }; include "*.conf";`, "", map[string]string{"/srv/s/z": "", "/srv/a.conf": zone("a")}, map[string]string{"/d/l": "/srv/s"}, "", "/etc/named.conf:1: the directory is not known: the path goes up from a symbolic link"},
		{"a backslash", `include "/d/\*.conf";`, "a.conf *.conf", nil, nil, "*.conf", ""},
		{"a character of two bytes", `include "/d/?"; include "/d/??x";`, "a é éx", nil, nil, "a éx", ""},
		{"a slash at the end", `include "/d/*/";`, "a/z", nil, nil, "", "not a regular file"},
		{"slashes and dots", `include "//d/./a//../*.conf";`, "a/z b.conf", nil, nil, "b.conf", ""},
		{"up from a link", `include "/d/l/../*.conf";`, "x.conf", map[string]string{"/srv/s/z": "", "/srv/y.conf": zone("y")}, map[string]string{"/d/l": "/srv/s"}, "", "the path goes up from a symbolic link"},
		{"up from a link, without a pattern", `include "/d/l/../x.conf";`, "x.conf", map[string]string{"/srv/s/z": ""}, map[string]string{"/d/l": "/srv/s"}, "", "the path goes up from a symbolic link"},
		{"in the directory of the options", `include "d/*"; options { directory "/e"; }; include "*";`, "a", map[string]string{"/e/b": zone("b"), "/b": zone("wrong")}, nil, "a b", ""},
		{"the directory of a file that is read before", `include "/d/*.conf";`, "x", map[string]string{"/d/a.conf": `include "x*";`, "/d/b.conf": `options { directory "/d"; };`, "/x": zone("wrong")}, nil, "x", ""},
		{"the directory of a file that is read later", `include "/d/*.conf";`, "x", map[string]string{"/d/b.conf": `include "x*";`, "/d/a.conf": `options { directory "/d"; };`, "/x": zone("right")}, nil, "right", ""},
		{"a directory that changes between two files", `include "d/*.conf";`, "a.conf", map[string]string{"/d/b.conf": `options { directory "/e"; };`, "/e/d/a.conf": zone("wrong")}, nil, "a.conf", ""},
		{"a pattern in a file that matches", `include "/d/*.conf";`, "sub/x sub/y", map[string]string{"/d/a.conf": `include "/d/sub/*";`}, nil, "sub/y sub/x", ""},
		{"a statement over two files", `include "/d/*.conf";`, "", map[string]string{"/d/b.conf": `zone "a"`, "/d/a.conf": `{ type master; allow-transfer { any; }; };`}, nil, "", "/d/b.conf: the last statement does not end in the file"},
		{"in a view", `view v { include "/d/*"; };`, "a b", nil, nil, "b a", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := bindMem(tt.more).AddFile("/etc/named.conf", tt.conf, 0o644, 0, 0)
			for _, name := range strings.Fields(tt.files) {
				m.AddFile("/d/"+name, zone(name), 0o644, 0, 0)
			}
			for name, target := range tt.links {
				m.AddSymlink(name, target)
				if strings.HasPrefix(name, "/tmp/") {
					m.SetOwner(name, 1000, 1000)
				}
			}
			cfg, err := ReadBindConfig(m, BindServer{Patterns: takesPatterns})
			if err != nil {
				t.Fatal(err)
			}
			var names []string
			for _, z := range cfg.Zones {
				names = append(names, z.Name)
			}
			skipped := strings.Join(cfg.Skipped, "; ")
			if got := strings.Join(names, " "); got != strings.ToLower(tt.want) || !strings.Contains(skipped, tt.skip) || tt.skip == "" && skipped != "" {
				t.Errorf("zones %q, skipped %q; want %q, %q", got, skipped, tt.want, tt.skip)
			}
		})
	}
}

func takesPatterns() (yes, known bool) { return true, true }

// BIND before 9.17 takes a pattern for a name, and nothing is read when the version is not known.
func TestBindIncludePatternsByVersion(t *testing.T) {
	files := map[string]string{
		"/etc/named.conf": `include "/d/*.conf";`,
		"/d/a.conf":       `zone "a" { type master; allow-transfer { any; }; };`,
	}
	literal := map[string]string{"/etc/named.conf": files["/etc/named.conf"], "/d/a.conf": files["/d/a.conf"], "/d/*.conf": `zone "star" { type master; };`}
	old := func() (yes, known bool) { return false, true }
	unknown := func() (yes, known bool) { return false, false }
	for _, tt := range []struct {
		name     string
		files    map[string]string
		patterns func() (bool, bool)
		want     string
		skip     string
	}{
		{"old", files, old, "", "/etc/named.conf:1: the file that is included does not exist (BIND before 9.18 takes no pattern)"},
		{"old, and a file of that name", literal, old, "star", ""},
		{"not known", files, unknown, "", "/etc/named.conf:1: the include has a pattern"},
		{"not known, and a file of that name", literal, unknown, "", "/etc/named.conf:1: the include has a pattern"},
		{"nobody says", literal, nil, "", "/etc/named.conf:1: the include has a pattern"},
		{"new", files, takesPatterns, "a", ""},
	} {
		cfg, err := ReadBindConfig(bindMem(tt.files), BindServer{Patterns: tt.patterns})
		if err != nil {
			t.Fatal(err)
		}
		got := ""
		for _, z := range cfg.Zones {
			got += z.Name
		}
		if skipped := strings.Join(cfg.Skipped, "; "); got != tt.want || !strings.Contains(skipped, tt.skip) || tt.skip == "" && skipped != "" {
			t.Errorf("%s: zones %q, skipped %q", tt.name, got, skipped)
		}
	}
}

// Below a new root, a pattern matches what is there, and what is bind mounted there when the server starts.
func TestBindIncludePatternsBelowARoot(t *testing.T) {
	zone := func(name string) string { return `zone "` + name + `" { type master; };` }
	m := bindMem(map[string]string{
		"/jail/etc/named.conf": `include "/etc/named*.zones"; include "/etc/n*/*.conf"; include "/srv/*";`,
		"/etc/named.b.zones":   zone("mounted"), "/etc/named.c.zones": zone("wrong"), "/jail/etc/named.a.zones": zone("own"),
		"/etc/named/x.conf": zone("dir"), "/etc/nsd/x.conf": zone("wrong"),
		"/srv/dns/z": zone("wrong"), "/jail/srv/dns/z": zone("link"), "/srv/other": zone("wrong"),
	}).AddDir("/jail/etc/named", 0o755, 0, 0).AddSymlink("/jail/srv/l", "/srv/dns/z")
	server := BindServer{Root: "/jail", Mounted: []string{"/etc/named.b.zones", "/etc/named.missing.zones", "/etc/named"}, Patterns: takesPatterns}
	cfg, err := ReadBindConfig(m, server)
	if err != nil {
		t.Fatal(err)
	}
	got := ""
	for _, z := range cfg.Zones {
		got += z.Name + " "
	}
	// /srv/dns matches too, and BIND does not start with a directory.
	if got != "mounted own dir link " || len(cfg.Skipped) != 1 || !strings.Contains(cfg.Skipped[0], "/srv/dns, which matches") {
		t.Errorf("zones %q, skipped %q", got, cfg.Skipped)
	}
}

// Links to a directory that is bind mounted below the new root, and in it, are followed as the server does, which sees only the new root.
func TestBindLinksAndMounts(t *testing.T) {
	for _, include := range []string{
		`include "/etc/zones-*/*.conf";`, `include "/etc/zones-b/b.conf";`, `include "/etc/named/l/*.conf";`, `include "/etc/named/l/b.conf";`,
		`include "/etc/named/l/../dns/*.conf";`, `options { directory "/etc/named/l/.."; }; include "d[n]s/*";`, `include "/etc/named/in/b.conf";`,
	} {
		m := bindMem(map[string]string{
			"/jail/etc/named.conf": include, "/srv/named/b.conf": `zone "b" { type master; allow-transfer { any; }; };`,
			"/jail/etc/zones-a/a.conf": "", "/jail/srv/dns/b.conf": `zone "b" { type master; allow-transfer { any; }; };`,
			"/srv/dns/b.conf": `zone "b" { type master; allow-transfer { none; }; };`,
		}).AddDir("/jail/etc/named", 0o755, 0, 0).AddSymlink("/jail/etc/zones-b", "named").
			AddSymlink("/etc/named", "/srv/named").AddSymlink("/srv/named/l", "/srv/dns").AddSymlink("/srv/named/in", ".")
		cfg, err := ReadBindConfig(m, BindServer{Root: "/jail", Mounted: []string{"/etc/named"}, Patterns: takesPatterns})
		if err != nil || len(cfg.Skipped) != 0 || zoneOf(t, cfg, "b").Transfer != "any" {
			t.Errorf("%s: %+v, %v", include, cfg, err)
		}
	}
}

// A file on the denylist that a pattern matches is refused, and the reason names the file and not what it holds.
func TestBindIncludePatternsReadNoOtherSecret(t *testing.T) {
	const key = "key k { algorithm hmac-sha256; secret \"PLANTED==\"; };\n"
	m := bindMem(map[string]string{
		"/etc/bind/named.conf":        "include \"/etc/bind/*.key\";\ninclude \"/etc/bind/keys/*.key\";\ninclude \"/etc/ssl/private/*\";\ninclude \"/etc/sh*\";\ninclude \"/d/*\";\nzone \"a\" { type master; };\n",
		"/etc/bind/ok.key":            key,
		"/etc/bind/keys/xfer.key":     key,
		"/etc/ssl/private/server.pem": key,
		"/etc/shadow":                 "root:$y$PLANTED:1::::::\n",
		"/d/broken":                   "key k { secret \"PLANTED",
		"/d/loose":                    "secret PLANTED",
	}).AddSymlink("/d/link", "/etc/shadow")
	cfg, err := ReadBindConfig(m, BindServer{Patterns: takesPatterns})
	if err != nil {
		t.Fatal(err)
	}
	refused := ErrDenied.Error()
	for _, want := range []string{
		"/etc/bind/named.conf:2: /etc/bind/keys/xfer.key, which matches the include, cannot be read: " + refused,
		"/etc/bind/named.conf:3: /etc/ssl/private/server.pem, which matches the include, cannot be read: " + refused,
		"/etc/bind/named.conf:4: /etc/shadow, which matches the include, cannot be read: " + refused,
		"/etc/bind/named.conf:5: /d/link, which matches the include, cannot be read: " + refused,
	} {
		if !slices.Contains(cfg.Skipped, want) {
			t.Errorf("%q is not in %q", want, cfg.Skipped)
		}
	}
	if text := fmt.Sprintf("%+v", cfg); strings.Contains(text, "PLANTED") || len(cfg.Zones) != 1 || len(cfg.Skipped) != 6 {
		t.Error(text)
	}
}

// An image that nobody trusts can have any number of files, and files that include each other.
func TestBindIncludeLimits(t *testing.T) {
	read := func(m *MemFS) *BindConfig {
		t.Helper()
		cfg, err := ReadBindConfig(m, BindServer{File: "/etc/named.conf", Patterns: takesPatterns})
		if err != nil {
			t.Fatal(err)
		}
		return cfg
	}
	limited := func(name string, cfg *BindConfig) {
		t.Helper()
		n := 0
		for _, s := range cfg.Skipped {
			if s == "too many included files" {
				n++
			}
		}
		if n != 1 {
			t.Errorf("%s: said %d times: %.300q", name, n, cfg.Skipped)
		}
	}
	many := func(files int) *MemFS {
		m := bindMem(map[string]string{"/etc/named.conf": `include "/d/*";`})
		for i := range files {
			m.AddFile(fmt.Sprintf("/d/%d", i), fmt.Sprintf(`zone "%d" { type master; };`, i), 0o644, 0, 0)
		}
		return m
	}
	if cfg := read(many(bindMaxFiles - 1)); len(cfg.Zones) != bindMaxFiles-1 || len(cfg.Skipped) != 0 {
		t.Errorf("%d zones, skipped %q", len(cfg.Zones), cfg.Skipped)
	}
	limited("files", read(many(bindMaxFiles)))

	circle := bindMem(map[string]string{"/etc/named.conf": `include "/d/*";`})
	for i := range 12 {
		circle.AddFile(fmt.Sprintf("/d/%d", i), `include "/d/*";`, 0o644, 0, 0)
	}
	limited("files that include each other", read(circle))

	names := bindMem(map[string]string{"/etc/named.conf": strings.Repeat(`include "/d/*x";`, 1001), "/d/x": ""})
	for i := range 1000 {
		names.AddFile(fmt.Sprintf("/d/%d", i), "", 0o644, 0, 0)
	}
	limited("names", read(names))
	limited("directories", read(bindMem(map[string]string{"/etc/named.conf": strings.Repeat(`include "/`+strings.Repeat("etc/../", 250)+`*x";`, 20)})))

	large := bindMem(map[string]string{"/etc/named.conf": `include "/d/*";`})
	comment := "#" + strings.Repeat("x", 15<<20)
	for i := range 6 {
		large.AddFile(fmt.Sprintf("/d/%d", i), comment, 0o644, 0, 0)
	}
	limited("bytes", read(large))
}
