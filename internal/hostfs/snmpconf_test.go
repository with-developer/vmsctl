package hostfs

import (
	"errors"
	"fmt"
	"io/fs"
	"path"
	"slices"
	"strings"
	"testing"
)

func snmpMem(text string) *MemFS {
	return NewMemFS().AddFile("/etc/snmp/snmpd.conf", text, 0o644, 0, 0)
}

func readSNMP(t *testing.T, m *MemFS) *SNMPConfig {
	t.Helper()
	cfg, err := ReadSNMPConfig(m, SNMPAgent{})
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func TestSNMPCommunities(t *testing.T) {
	tests := []struct {
		name, conf string
		want       []SNMPCommunity
	}{
		{"a strong community limited to a network", "rocommunity 'V3ry-long-string' 10.1.0.0/16\n",
			[]SNMPCommunity{{Directive: "rocommunity", Source: "10.1.0.0/16"}}},
		{"a short one", "rwcommunity abc localhost\n", []SNMPCommunity{{Directive: "rwcommunity", Weak: "shorter than 8 characters", Source: "localhost"}}},
		{"the default source", "rocommunity Str0ng-and-long default\n", []SNMPCommunity{{Directive: "rocommunity", Unrestricted: true}}},
		{"no source", "rocommunity6 Str0ng-and-long\n", []SNMPCommunity{{Directive: "rocommunity6", Unrestricted: true}}},
		{"the whole address space", "rocommunity Str0ng-and-long 0.0.0.0/0\n", []SNMPCommunity{{Directive: "rocommunity", Unrestricted: true}}},
		{"other spellings of the whole address space", "rocommunity Str0ng-and-long 0/0\nrocommunity Str0ng-and-long ::0/0\nrocommunity Str0ng-and-long 10.0.0.0/0\nrocommunity Str0ng-and-long 10.0.0.0/0.0.0.0\n",
			[]SNMPCommunity{{Directive: "rocommunity", Unrestricted: true}, {Directive: "rocommunity", Unrestricted: true}, {Directive: "rocommunity", Unrestricted: true}, {Directive: "rocommunity", Unrestricted: true}}},
		{"a narrow prefix is a restriction", "rocommunity Str0ng-and-long 10.0.0.0/8\nrocommunity Str0ng-and-long 192.0.2.1/32\n",
			[]SNMPCommunity{{Directive: "rocommunity", Source: "10.0.0.0/8"}, {Directive: "rocommunity", Source: "192.0.2.1/32"}}},
		{"authcommunity takes types first", "authcommunity log,net Private-but-long 192.0.2.7\n", []SNMPCommunity{{Directive: "authcommunity", Source: "192.0.2.7"}}},
		{"com2sec with a context", "com2sec -Cn ctx sec 192.0.2.0/24 private\n", []SNMPCommunity{{Directive: "com2sec", Weak: "a well-known name", Source: "192.0.2.0/24"}}},
		{"case does not hide a well-known name", "rocommunity PUBLIC 192.0.2.1\n", []SNMPCommunity{{Directive: "rocommunity", Weak: "a well-known name", Source: "192.0.2.1"}}},
		{"a comment is not a directive", "# rocommunity public\nsysName x # rocommunity public\n", []SNMPCommunity{}},
		{"an apostrophe inside a word", "sysLocation Bob's server room\nsyscontact O'Brien <ops@example.org>\nrocommunity Str0ng-and-long 192.0.2.1\n",
			[]SNMPCommunity{{Directive: "rocommunity", Source: "192.0.2.1"}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := readSNMP(t, snmpMem(tt.conf))
			if len(cfg.Skipped) != 0 {
				t.Errorf("skipped %v", cfg.Skipped)
			}
			if len(cfg.Communities) != len(tt.want) {
				t.Fatalf("communities %+v, want %+v", cfg.Communities, tt.want)
			}
			for i, c := range tt.want {
				got := cfg.Communities[i]
				got.Where = ""
				if got != c {
					t.Errorf("community %d = %+v, want %+v", i, got, c)
				}
			}
		})
	}
}

func TestSNMPListen(t *testing.T) {
	tests := []struct {
		name, conf string
		loopback   bool
		listen     int
	}{
		{"loopback only", "agentaddress 127.0.0.1,[::1]\n", true, 2},
		{"with protocols and ports", "agentAddress udp:127.0.0.1:161,udp6:[::1]:161\n", true, 2},
		{"a bare port is every interface", "agentaddress udp:161\n", false, 1},
		{"an external address", "agentaddress 127.0.0.1,192.0.2.5:161\n", false, 2},
		{"unix socket", "agentaddress unix:/var/run/snmp.sock\n", true, 1},
		{"not set", "sysName x\n", false, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := readSNMP(t, snmpMem(tt.conf))
			if cfg.LoopbackOnly != tt.loopback || len(cfg.Listen) != tt.listen {
				t.Errorf("%+v, want loopback %v, %d addresses", cfg, tt.loopback, tt.listen)
			}
		})
	}
}

func TestSNMPIncludes(t *testing.T) {
	m := snmpMem("includeFile /etc/snmp/extra.conf\nincludeDir /etc/snmp/snmpd.conf.d\nincludeFile extra.conf\n").
		AddFile("/etc/snmp/extra.conf", "rocommunity Longer-string-1 192.0.2.1\nincludeFile /etc/snmp/snmpd.conf\n", 0o644, 0, 0).
		AddDir("/etc/snmp/snmpd.conf.d", 0o755, 0, 0).
		AddFile("/etc/snmp/snmpd.conf.d/local.conf", "rwcommunity private 192.0.2.2\n", 0o644, 0, 0).
		AddFile("/etc/snmp/snmpd.conf.d/notes.txt", "rwcommunity ignored 192.0.2.3\n", 0o644, 0, 0)
	cfg := readSNMP(t, m)
	// extra.conf is read once, though two lines name it, and it includes the main file: a cycle.
	if len(cfg.Communities) != 2 || cfg.Communities[0].Directive != "rocommunity" || cfg.Communities[1].Directive != "rwcommunity" || len(cfg.Skipped) != 0 {
		t.Errorf("communities %+v, skipped %v", cfg.Communities, cfg.Skipped)
	}
	// snmpd.local.conf is read too.
	m.AddFile("/etc/snmp/snmpd.local.conf", "rocommunity Local-string-9 192.0.2.9\n", 0o644, 0, 0)
	if cfg = readSNMP(t, m); len(cfg.Communities) != 3 {
		t.Errorf("snmpd.local.conf was not read: %+v", cfg.Communities)
	}
	// A file named by includeFile that is nowhere could hold anything.
	cfg = readSNMP(t, snmpMem("includeFile missing.conf\n"))
	if len(cfg.Skipped) != 1 || !strings.Contains(cfg.Skipped[0], "missing.conf") {
		t.Errorf("skipped %v", cfg.Skipped)
	}
	// A missing includeDir is ignored, as net-snmp does.
	if cfg = readSNMP(t, snmpMem("includeDir /etc/snmp/none.d\n")); len(cfg.Skipped) != 0 {
		t.Errorf("skipped %v", cfg.Skipped)
	}
}

// The sections and the names of files, compared with what snmpd of Debian 12
// and Rocky Linux 9 answers.
func TestSNMPSectionsAndNames(t *testing.T) {
	const public = "rocommunity public\n"
	for name, tc := range map[string]struct {
		conf    string
		agent   SNMPAgent
		files   map[string]string
		want    int // communities
		skipped string
	}{
		"a section that is not known":     {conf: "[myagent]\n" + public, want: 1},
		"a section in another case":       {conf: "[SNMP]\n" + public, want: 1},
		"the section of another program":  {conf: "[agentx]\n" + public},
		"back in another case":            {conf: "[snmp]\n[SNMPD]\n" + public},
		"an unknown section for one line": {conf: "[snmptrapd] agentAddress 127.0.0.1\n[myagent] " + public},
		"a section for one line":          {conf: "[snmp]\n[snmpd] " + public + public, want: 1},
		"an include for one line":         {conf: "[snmpd] includeFile /srv/a\n", files: map[string]string{"/srv/a": public}},
		"bytes that are not text":         {conf: "[\xe9\xe9\xe9]\nincludeFile /srv/\xe9\n", files: map[string]string{"/srv/\xe9": public}, want: 1},
		"an escaped include":              {conf: "include\\File /srv/a\n", skipped: "an include that is not understood"},
		"back":                            {conf: "[snmp]\n[snmpd]\n" + public, want: 1},
		"snmpd is not known to another":   {agent: SNMPAgent{Name: "foo"}, files: map[string]string{"/etc/snmp/foo.conf": "[snmpd]\n" + public}, want: 1},
		"a name with a space":             {conf: "includeFile /srv/my agent.conf\n", files: map[string]string{"/srv/my agent.conf": public}, want: 1},
		"a quoted name":                   {conf: "includeFile \"/srv/a.conf\"\n", files: map[string]string{"/srv/a.conf": public}, skipped: "a.conf\""},
		"a name with a comment":           {conf: "includeDir /srv/a # x\n", files: map[string]string{"/srv/a/a.conf": public}},
		"a searched name":                 {conf: "includeSearch extra\n", files: map[string]string{"/usr/share/snmp/extra.conf": public}, want: 1},
		"a searched name that is nowhere": {conf: "includeSearch extra\n"},
		"a relative directory":            {conf: "includeDir z\n", files: map[string]string{"/etc/snmp/z/a.conf": public}, skipped: "/etc/snmp/snmpd.conf:1: includeDir without a full path"},
		"a relative file elsewhere":       {conf: "includeFile /srv/a\n", files: map[string]string{"/srv/a": "includeFile b.conf\n", "/etc/snmp/b.conf": public}, skipped: "/srv/b.conf"},
		"another state directory":         {files: map[string]string{"/etc/snmp/snmp.conf": "persistentDir /srv\n", "/srv/snmpd.conf": public}, want: 1},
		"the last state directory": {
			files: map[string]string{
				"/etc/snmp/snmp.conf": "persistentDir /a\npersistentDir /srv\n", "/a/snmpd.conf": public, "/srv/snmpd.conf": public + public,
				"/var/lib/snmp/snmpd.conf": "agentaddress 127.0.0.1\n" + public,
			}, want: 2,
		},
		"two state directories":          {agent: SNMPAgent{PersistentDir: "/a:/srv"}, files: map[string]string{"/a/snmpd.conf": public, "/srv/snmpd.0.conf": public}, want: 2},
		"a state with another one":       {files: map[string]string{"/var/lib/snmp/snmp.conf": "persistentDir /srv\n"}, skipped: "names another directory"},
		"a state of the command line":    {agent: SNMPAgent{Lines: []SNMPLine{{Text: "persistentDir /srv"}}}, files: map[string]string{"/srv/snmpd.conf": public, "/etc/snmp/snmp.conf": "persistentDir /a\n"}, want: 1},
		"a searched name in the state":   {conf: "includeSearch extra.conf\n", files: map[string]string{"/var/lib/snmp/extra.local.conf": public}, want: 1},
		"an include of the command line": {agent: SNMPAgent{Lines: []SNMPLine{{Text: "includeFile /srv/a"}}}, files: map[string]string{"/srv/a": "agentaddress 127.0.0.1\n"}},
		"a section of the command line":  {agent: SNMPAgent{Lines: []SNMPLine{{Text: "[snmpd] " + public}}}, skipped: "a setting with a section"},
		"a relative state directory":     {files: map[string]string{"/etc/snmp/snmp.conf": "persistentDir x\n"}, skipped: "keeps its state are not known"},
		"too many directories":           {agent: SNMPAgent{ConfDirs: slices.Repeat([]string{"/srv"}, 51)}, skipped: "too many configuration directories"},
		"an address of an unread state": {
			agent: SNMPAgent{ConfDirs: []string{"/etc/snmp"}},
			files: map[string]string{"/var/lib/snmp/snmpd.conf": "agentaddress 127.0.0.1\n" + public},
		},
	} {
		m := snmpMem(tc.conf)
		for file, text := range tc.files {
			m.AddFile(file, text, 0o600, 0, 0)
		}
		cfg, err := ReadSNMPConfig(m, tc.agent)
		if err != nil {
			t.Fatal(err)
		}
		if reason := strings.Join(cfg.Skipped, "\n"); len(cfg.Communities) != tc.want || cfg.LoopbackOnly || !strings.Contains(reason, tc.skipped) || tc.skipped == "" && reason != "" {
			t.Errorf("%s: %+v", name, cfg)
		}
	}
}

// Files that are not there do not count, files that are read do.
func TestSNMPManyFiles(t *testing.T) {
	m := snmpMem("includeDir /srv\n")
	for n := range 45 {
		m.AddFile(fmt.Sprintf("/srv/%d.conf", n), "sysName x\n", 0o644, 0, 0)
	}
	if cfg := readSNMP(t, m); len(cfg.Skipped) != 0 {
		t.Errorf("skipped %v", cfg.Skipped)
	}
	for n := range 10 {
		m.AddFile(fmt.Sprintf("/srv/more%d.conf", n), "sysName x\n", 0o644, 0, 0)
	}
	if cfg := readSNMP(t, m); !slices.Contains(cfg.Skipped, "too many included files") {
		t.Errorf("skipped %v", cfg.Skipped)
	}
}

// A line longer than the scanner's limit stops the read: the rest of the file
// is not seen, and the config says so.
func TestSNMPLongLineIsIncomplete(t *testing.T) {
	cfg := readSNMP(t, snmpMem("sysName "+strings.Repeat("x", 2<<20)+"\nrocommunity public\n"))
	if len(cfg.Skipped) != 1 || !strings.Contains(cfg.Skipped[0], "the rest of the file was not read") {
		t.Errorf("skipped %v", cfg.Skipped)
	}
}

func TestSNMPFields(t *testing.T) {
	for in, want := range map[string]string{
		`rocommunity "a b" 10.0.0.0/8`: "rocommunity|a b|10.0.0.0/8",
		`rocommunity 'x y'   # note`:   "rocommunity|x y",
		`  # only a comment`:           "",
		`rocommunity a#b src`:          "rocommunity|a#b|src",
		"\trocommunity\tpublic\t":      "rocommunity|public",
		`sysLocation Bob's room`:       "sysLocation|Bob's|room",
		`rocommunity pub\lic "a\"b"`:   "rocommunity|public|a\"b",
		`"rocommunity"public`:          "rocommunity|public",
	} {
		got, ok := snmpFields(in)
		if !ok || strings.Join(got, "|") != want {
			t.Errorf("snmpFields(%q) = %q, %v; want %q", in, got, ok, want)
		}
	}
	if _, ok := snmpFields(`rocommunity "unterminated`); ok {
		t.Error("an unbalanced quote must be reported")
	}
}

// The agent's files hold secrets: generic reads are refused.
func TestSNMPFilesAreDenied(t *testing.T) {
	m := snmpMem("rocommunity secret\n").
		AddFile("/etc/snmp/snmpd.local.conf", "x", 0o644, 0, 0).
		AddFile("/etc/snmp/snmpd.conf.d/a.conf", "x", 0o644, 0, 0).
		AddFile("/var/lib/net-snmp/snmpd.conf", "usmUser x", 0o600, 0, 0).
		AddFile("/var/net-snmp/snmpd.conf", "usmUser x", 0o600, 0, 0).
		AddFile("/usr/lib/x86_64-linux-gnu/snmp/snmpd.conf", "x", 0o644, 0, 0).
		AddFile("/usr/share/snmp/snmp.conf", "x", 0o644, 0, 0)
	for _, name := range []string{"/var/net-snmp/snmpd.conf", "/usr/lib/x86_64-linux-gnu/snmp/snmpd.conf", "/usr/share/snmp/snmp.conf", "/etc/snmp/snmpd.conf", "/etc/snmp/snmpd.local.conf", "/etc/snmp/snmpd.conf.d/a.conf", "/var/lib/net-snmp/snmpd.conf"} {
		if _, err := m.ReadFile(name); !errors.Is(err, ErrDenied) {
			t.Errorf("ReadFile(%s) err = %v, want ErrDenied", name, err)
		}
	}
}

// Those in a home directory too, wherever it is, and the copies next to them. Only this parser reads them.
func TestSNMPHomeFiles(t *testing.T) {
	const conf = "rocommunity PLANTED-community 192.0.2.1\ncreateUser alice SHA PLANTED-passphrase\nagentaddress 127.0.0.1\n"
	for _, home := range []string{"/root", "/home/alice", "/var/lib/svc", "/srv/data/homes/a/bob", "/"} {
		dir := path.Join(home, ".snmp")
		m := NewMemFS().AddFile(dir+"/snmpd.conf", conf+"includeFile more.d/site.conf\n", 0o600, 0, 0).
			AddFile(dir+"/snmp.conf", "defAuthPassphrase PLANTED-passphrase\n", 0o600, 0, 0).
			AddFile(dir+"/snmpd.conf.bak", conf, 0o600, 0, 0).
			AddFile(dir+"/more.d/site.conf", conf, 0o600, 0, 0).
			AddSymlink("/tmp/innocent", dir+"/snmpd.conf")
		for _, name := range []string{dir + "/snmpd.conf", dir + "/snmp.conf", dir + "/snmpd.conf.bak", dir + "/more.d/site.conf", "/tmp/innocent"} {
			if data, err := m.ReadFile(name); !errors.Is(err, ErrDenied) || len(data) > 0 {
				t.Errorf("ReadFile(%s) = %q, %v, want ErrDenied", name, data, err)
			}
		}
		cfg, err := ReadSNMPConfig(m, SNMPAgent{Home: home})
		if err != nil {
			t.Fatal(err)
		}
		if len(cfg.Communities) != 2 || !cfg.LoopbackOnly || len(cfg.Skipped) != 0 {
			t.Errorf("%s: the parser did not read the files: %+v", home, cfg)
		}
		if text := fmt.Sprintf("%+v", cfg); strings.Contains(text, "PLANTED") {
			t.Errorf("a secret is in the result: %s", text)
		}
	}
}

// A user can put a link to any file where the agent looks for its own, and so can the agent's in the
// directory of its state: what is on the denylist stays there, except the files of net-snmp.
func TestSNMPFileThatIsALink(t *testing.T) {
	for target, want := range map[string]bool{
		"/etc/shadow": false, "/etc/wpa_supplicant.conf": false, "/root/.ssh/config": false,
		"/etc/snmp/agent.conf": true, "/srv/dotfiles/snmpd.conf": true, "/home/bob/.snmp/snmpd.conf": true,
	} {
		b := NewImageBuilder()
		b.BeginLayer()
		dirs := map[string]bool{"/": true}
		add := func(e ImageEntry) {
			for i, c := range e.Path {
				if parent := e.Path[:i]; c == '/' && i > 0 && !dirs[parent] {
					dirs[parent] = true
					if err := b.Add(dir(parent)); err != nil {
						t.Fatal(err)
					}
				}
			}
			if err := b.Add(e); err != nil {
				t.Fatal(err)
			}
		}
		add(file(target, "rocommunity public\n", 0o600))
		add(ImageEntry{Path: "/srv/hard/.snmp/snmpd.conf", Type: ImageHardlink, Target: target})
		image := b.Finish(nil)
		mem := NewMemFS().AddFile(target, "rocommunity public\n", 0o600, 0, 0).
			AddSymlink("/home/alice/.snmp/snmpd.conf", target).AddSymlink("/var/lib/snmp/snmpd.conf", target)
		for dir, fsys := range map[string]FS{"/home/alice/.snmp": mem, "/var/lib/snmp": mem, "/srv/hard/.snmp": image} {
			cfg, err := ReadSNMPConfig(fsys, SNMPAgent{ConfDirs: []string{dir}})
			if err != nil {
				t.Fatal(err)
			}
			if read := len(cfg.Communities) == 1; read != want || read == (len(cfg.Skipped) > 0) {
				t.Errorf("%s has a link to %s: read %v, want %v; skipped %v", dir, target, read, want, cfg.Skipped)
			}
			if _, err := fsys.ReadFile(dir + "/snmpd.conf"); !errors.Is(err, ErrDenied) {
				t.Errorf("ReadFile of a link in %s to %s: %v", dir, target, err)
			}
		}
	}
}

func TestSNMPUnreadable(t *testing.T) {
	m := snmpMem("rocommunity x\n").SetError("/etc/snmp/snmpd.conf", fs.ErrPermission)
	if _, err := ReadSNMPConfig(m, SNMPAgent{}); !errors.Is(err, fs.ErrPermission) {
		t.Errorf("err = %v", err)
	}
}

func FuzzSNMPConfig(f *testing.F) {
	f.Add("rocommunity public default\ncom2sec n 10.0.0.0/8 secret\nagentaddress 127.0.0.1,[::1]\nincludeDir /etc/snmp/snmpd.conf.d\n")
	f.Add("rocommunity \"unterminated\n")
	f.Add("[\xe9\xe9] includeFile a\n[snmp] persistentDir \"/a:/b\" # x\nincludeSearch \xe9.conf\n[agentx]\n")
	f.Fuzz(func(_ *testing.T, text string) {
		_, _ = ReadSNMPConfig(snmpMem(text), SNMPAgent{Lines: []SNMPLine{{Text: text}}})
	})
}

// A symbolic link to a .conf file in an include directory is followed, as net-snmp does.
func TestSNMPIncludeDirFollowsLinks(t *testing.T) {
	m := snmpMem("includeDir /etc/snmp/snmpd.conf.d\n").
		AddDir("/etc/snmp/snmpd.conf.d", 0o755, 0, 0).
		AddFile("/srv/cfg/site.conf", "rocommunity public\n", 0o644, 0, 0).
		AddSymlink("/etc/snmp/snmpd.conf.d/site.conf", "/srv/cfg/site.conf")
	cfg := readSNMP(t, m)
	if len(cfg.Communities) != 1 || cfg.Communities[0].Weak != "a well-known name" {
		t.Errorf("communities %+v, skipped %v", cfg.Communities, cfg.Skipped)
	}
}

// A path a configuration names is read as any file is: the denylist applies to it.
func TestSNMPIncludeOfASecretFileIsRefused(t *testing.T) {
	m := snmpMem("includeFile /etc/ssh/ssh_host_rsa_key\n").
		AddFile("/etc/ssh/ssh_host_rsa_key", "rocommunity public\n", 0o600, 0, 0)
	cfg := readSNMP(t, m)
	if len(cfg.Communities) != 0 || len(cfg.Skipped) != 1 {
		t.Errorf("communities %+v, skipped %v", cfg.Communities, cfg.Skipped)
	}
}

// The path of an included file may not lead out of the agent's directories and
// still count as one of its own files.
func TestSNMPOwnFilePaths(t *testing.T) {
	m := snmpMem("includeFile /etc/snmp/../wpa_supplicant.conf\nincludeFile ../wpa_supplicant.conf\n").
		AddFile("/etc/wpa_supplicant.conf", "rocommunity public\n", 0o600, 0, 0)
	cfg, err := ReadSNMPConfig(m, SNMPAgent{Files: []string{"/etc/snmp/../wpa_supplicant.conf"}, ConfDirs: []string{"/etc/snmp/../snmp"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Communities) != 0 || len(cfg.Skipped) != 1 {
		t.Errorf("communities %+v, skipped %v", cfg.Communities, cfg.Skipped)
	}
}
