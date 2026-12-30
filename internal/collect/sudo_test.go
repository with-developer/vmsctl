package collect

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"strings"
	"testing"

	"github.com/with-developer/vmsctl/internal/facts"
)

func TestSudoDefaults(t *testing.T) {
	t.Parallel()
	const file = sudoersFile
	stock := loadTree(t, "kernel/rocky-9")[file]
	invalid := facts.Invalid("a value that is not shown")
	for _, tt := range []struct {
		name    string
		changes map[string]string
		key     string
		want    string
	}{
		{"stock", nil, "timestamp_timeout", " | no Defaults line sets timestamp_timeout"},
		{"after the stock lines", map[string]string{file: stock + "Defaults timestamp_timeout=0\n"}, "timestamp_timeout", "0 | " + file + ":121"},
		{"set", map[string]string{file: "Defaults timestamp_timeout=0\n"}, "timestamp_timeout", "0 | " + file + ":1"},
		{"with blanks and quotes", map[string]string{file: "  Defaults\t timestamp_timeout  =  \"0\" # x\n"}, "timestamp_timeout", "0 | " + file + ":1"},
		{"among others", map[string]string{file: "Defaults !visiblepw, secure_path=\"/a, timestamp_timeout=5\", timestamp_timeout=0\n"}, "timestamp_timeout", "0 | " + file + ":1"},
		{"over two lines", map[string]string{file: "Defaults \\\n  timestamp_timeout=0\n"}, "timestamp_timeout", "0 | " + file + ":1"},
		{"a comment", map[string]string{file: "# Defaults timestamp_timeout=0\n#Defaults timestamp_timeout=0\n"}, "timestamp_timeout", " | no Defaults line sets timestamp_timeout"},
		{"two lines", map[string]string{file: "Defaults timestamp_timeout=0\nDefaults timestamp_timeout=5\n"}, "timestamp_timeout", "0 and 5 | " + file + ":1, " + file + ":2"},
		{"twice in a line", map[string]string{file: "Defaults timestamp_timeout=0, timestamp_timeout=5\n"}, "timestamp_timeout", "0 and 5 | "},
		{"for a user", map[string]string{file: "Defaults:alice timestamp_timeout=0\n"}, "timestamp_timeout", "0, not for all users | "},
		{"another value for a user", map[string]string{file: "Defaults timestamp_timeout=0\nDefaults:alice, bob timestamp_timeout=5\n"}, "timestamp_timeout", "0 and 5 | "},
		{"for a host, a command and a role", map[string]string{file: "Defaults@h timestamp_timeout=1\nDefaults!/bin/x timestamp_timeout=2\nDefaults>root timestamp_timeout=3\nDefaults timestamp_timeout=0\n"}, "timestamp_timeout", "1 and 2 and 3 and 0 | " + file + ":1, " + file + ":2, " + file + ":3 and 1 more"},
		{"below zero", map[string]string{file: "Defaults timestamp_timeout=-1\n"}, "timestamp_timeout", "-1 | "},
		{"turned off", map[string]string{file: "Defaults !timestamp_timeout\n"}, "timestamp_timeout", invalid + " | "},
		{"in two files", map[string]string{file: stock + "Defaults timestamp_timeout=0\n", sudoersDir + "/x": "Defaults timestamp_timeout=0\n"}, "timestamp_timeout", "0, in more than one file | "},
		{"in a file of sudoers.d", map[string]string{sudoersDir + "/x": "Defaults timestamp_timeout=0\n"}, "timestamp_timeout", "0 | " + sudoersDir + "/x:1"},
		{"in a file that sudo passes over", map[string]string{sudoersDir + "/x.conf": "Defaults timestamp_timeout=0\n", sudoersDir + "/y~": "Defaults timestamp_timeout=0\n"}, "timestamp_timeout", "0, which sudo passes over, in more than one file | "},
		{"another value in a file that sudo passes over", map[string]string{file: "Defaults timestamp_timeout=0\n", sudoersDir + "/x.conf": "Defaults timestamp_timeout=5\n"}, "timestamp_timeout", "0 and 5, in more than one file | "},
		{"the directory is not included", map[string]string{file: "root ALL=(ALL) ALL\n## includedir /etc/sudoers.d\n", sudoersDir + "/x": "Defaults timestamp_timeout=0\n"}, "timestamp_timeout", "0, which sudo passes over | "},
		{"an included file", map[string]string{file: "@include sudoers.local\n", "/etc/sudoers.local": "Defaults timestamp_timeout=0\n"}, "timestamp_timeout", "0 | /etc/sudoers.local:1"},
		{"a file that includes itself", map[string]string{file: "Defaults timestamp_timeout=0\n#include /etc/sudoers\n"}, "timestamp_timeout", "0 | " + file + ":1"},
		{"the name of the host in a file", map[string]string{file: "Defaults timestamp_timeout=0\n@include /etc/sudoers.%h\n"}, "timestamp_timeout", "? " + file + ":2: which file is included is not certain"},
		{"another file", map[string]string{file: "Defaults timestamp_timeout=0\n", "/etc/sudo.conf": "Plugin sudoers_policy sudoers.so sudoers_file=/etc/x\n"}, "timestamp_timeout", "? /etc/sudo.conf:1: sudo may not take its rules from /etc/sudoers"},
		{"another plugin", map[string]string{file: "Defaults timestamp_timeout=0\n", "/etc/sudo.conf": "Plugin sudoers_policy /opt/x.so\n"}, "timestamp_timeout", "? /etc/sudo.conf:1: "},

		{"many values", map[string]string{file: func() string {
			var b strings.Builder
			for i := range 30_000 {
				fmt.Fprintf(&b, "Defaults timestamp_timeout=%d\n", i)
			}
			return b.String()
		}()}, "timestamp_timeout", "0 and 1 and 2 and 3 and 4 and 5 and 6 and 7 and 8 and 9 and others | "},

		{"an audit plugin with another file", map[string]string{file: "Defaults timestamp_timeout=0\n", "/etc/sudo.conf": "# x\nplugin sudoers_audit \\\n sudoers.so sudoers_file=/etc/x\n"}, "timestamp_timeout", "? /etc/sudo.conf:2: "},
		{"a second policy", map[string]string{file: "Defaults timestamp_timeout=0\n", "/etc/sudo.conf": "Plugin sudoers_policy /usr/libexec/sudo/sudoers.so\nPlugin x_policy x.so\n"}, "timestamp_timeout", "0 | "},
		{"a policy of another program", map[string]string{file: "Defaults timestamp_timeout=0\n", "/etc/sudo.conf": "Plugin python_policy python_plugin.so\nPlugin sudoers_policy sudoers.so\n"}, "timestamp_timeout", "? /etc/sudo.conf:1: "},
		{"an included file with a comment", map[string]string{file: "Defaults timestamp_timeout=0\n@include /etc/local # x\n", "/etc/local": "Defaults timestamp_timeout=5\n"}, "timestamp_timeout", "0 and 5, in more than one file | "},
		{"an included directory with a comment", map[string]string{file: "Defaults timestamp_timeout=0\n#includedir /etc/sudoers.d # x\n", sudoersDir + "/x": "Defaults timestamp_timeout=5\n"}, "timestamp_timeout", "0 and 5, in more than one file | "},
		{"a blank in the name", map[string]string{file: "@include /etc/a\\ b\n@include \"/etc/c d\"x\n", "/etc/a b": "Defaults timestamp_timeout=1\n", "/etc/c d": "Defaults timestamp_timeout=2\n"}, "timestamp_timeout", "1 and 2, in more than one file | "},
		{"a name in the next line", map[string]string{file: "Defaults timestamp_timeout=0\n@include \\\n/etc/x\n"}, "timestamp_timeout", "? " + file + ":2: "},
		{"an included file that is not there", map[string]string{file: "Defaults timestamp_timeout=0\n@include /etc/x\n"}, "timestamp_timeout", "? " + file + ":2: the included file does not exist"},
		{"an include that is a comment", map[string]string{file: " #include /etc/local\n# include /etc/local\n", "/etc/local": "Defaults timestamp_timeout=0\n"}, "timestamp_timeout", " | no Defaults line"},

		{"off", map[string]string{file: "Defaults !targetpw\n"}, "targetpw", "off | " + file + ":1"},
		{"off with a blank", map[string]string{file: "Defaults ! targetpw\n"}, "targetpw", "off | " + file + ":1"},
		{"twice not", map[string]string{file: "Defaults !!targetpw\n"}, "targetpw", "on | "},
		{"on", map[string]string{file: "Defaults !rootpw,targetpw\n"}, "targetpw", "on | "},
		{"off and then on for a group", map[string]string{file: "Defaults !targetpw\nDefaults:%wheel targetpw\n"}, "targetpw", "off and on | "},
		{"the three in two files", map[string]string{file: stock + "Defaults !targetpw\n", sudoersDir + "/x": "Defaults !rootpw\n"}, "targetpw", "off, in more than one file | "},
		{"a comma at the end", map[string]string{file: "Defaults timestamp_timeout=0,\n"}, "timestamp_timeout", "0, which sudo passes over | " + file + ":1"},
		{"a comma after a comma", map[string]string{file: "Defaults timestamp_timeout=0,,!lecture\n"}, "timestamp_timeout", "0, which sudo passes over | "},
		{"no comma", map[string]string{file: "Defaults timestamp_timeout=0, use_pty requiretty\n"}, "timestamp_timeout", "0, which sudo passes over | "},
		{"no comma after it", map[string]string{file: "Defaults timestamp_timeout=0 use_pty\n"}, "timestamp_timeout", " | no Defaults line"},
		{"an option without a value", map[string]string{file: "Defaults timestamp_timeout=0, env_keep=\n"}, "timestamp_timeout", "0, which sudo passes over | "},
		{"a value for one that is off", map[string]string{file: "Defaults timestamp_timeout=0, !passwd_tries=3\n"}, "timestamp_timeout", "0, which sudo passes over | "},
		{"a name with capital letters", map[string]string{file: "Defaults timestamp_timeout=0, Env_reset\n"}, "timestamp_timeout", "0, which sudo passes over | "},
		{"a quote that does not end", map[string]string{file: "Defaults timestamp_timeout=0, passprompt=\"x\\\"\n"}, "timestamp_timeout", "0, which sudo passes over | "},
		{"an ID after it", map[string]string{file: "Defaults timestamp_timeout=0 #1\n"}, "timestamp_timeout", " | no Defaults line"},
		{"a name that sudo does not know", map[string]string{file: "Defaults timestamp_timeout=0, hunter = x\n"}, "timestamp_timeout", "0 | "},
		{"an error in another line", map[string]string{file: "Defaults timestamp_timeout=0\nDefaults !lecture,\n"}, "timestamp_timeout", "0 | "},
		{"another value in a line with an error", map[string]string{file: "Defaults timestamp_timeout=0\nDefaults timestamp_timeout=5,\n"}, "timestamp_timeout", "0 and 5 | "},
		{"an error for the three", map[string]string{file: "Defaults !targetpw, !rootpw, !runaspw,\n"}, "rootpw", "off, which sudo passes over | "},
		{"after backslashes in quotes", map[string]string{file: "Defaults passprompt=\"a\\\\\" # b\", targetpw\n"}, "targetpw", "on | "},
		{"not not, and not", map[string]string{file: "Defaults !! ! targetpw !!, lecture =!! x!\n"}, "targetpw", "off | "},
		{"not, and not again", map[string]string{file: "Defaults !rootpw, ! !targetpw\n"}, "rootpw", "off, which sudo passes over | "},
		{"a longer name", map[string]string{file: "Defaults !targetpwx, xtargetpw\n"}, "targetpw", " | no Defaults line sets targetpw"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			s, f := collectOf[Sudo](t, sudoCollector{}, kernelHost(t, tt.changes), false)
			if got := said(f, "defaults", tt.key, s.Defaults); !strings.HasPrefix(got, tt.want) {
				t.Errorf("got  %s\nwant %s", got, tt.want)
			}
		})
	}
}

func TestSudoFound(t *testing.T) {
	t.Parallel()
	const file = sudoersFile
	stock := loadTree(t, "kernel/rocky-9")[file]
	for _, tt := range []struct {
		name string
		text string
		key  string
		want bool
	}{
		{"stock", stock, "nopasswd", false},
		{"a tag", "%wheel ALL=(ALL) NOPASSWD: ALL\n", "nopasswd", true},
		{"no blank", "%wheel ALL=(ALL)NOPASSWD:ALL\n", "nopasswd", true},
		{"a comment after a line", "%wheel ALL=(ALL) ALL # NOPASSWD: ALL\n", "nopasswd", false},
		{"after the ID of a user", "#1000 ALL=(ALL) NOPASSWD: ALL\n", "nopasswd", true},
		{"after the ID of a group", "%#10 ALL=(ALL) NOPASSWD: ALL\n", "nopasswd", true},
		{"after a comment that ends in a backslash", "# x \\\nalice ALL=NOPASSWD: ALL\n", "nopasswd", true},
		{"after a # in quotes", "\"#x\" ALL=NOPASSWD: ALL\n", "nopasswd", true},
		{"after an escaped #", "a\\#b ALL=NOPASSWD: ALL\n", "nopasswd", true},
		{"over two lines", "alice ALL=(ALL) \\\n  NOPASSWD: ALL\n", "nopasswd", true},
		{"without a line end", "alice ALL=(ALL) NOPASSWD: ALL \\", "nopasswd", true},
		{"a line end of Windows", "alice ALL=(ALL) \\\r\nNOPASSWD: ALL\r\n", "nopasswd", true},

		{"stock", stock, "not_authenticate", false},
		{"not_authenticate", "Defaults !authenticate\n", "not_authenticate", true},
		{"for a user", "Defaults:alice !lecture, ! authenticate\n", "not_authenticate", true},
		{"authenticate", "Defaults authenticate\n", "not_authenticate", false},

		{"stock", stock, "everyone", false},
		{"everyone", "ALL ALL=(ALL) ALL\n", "everyone", true},
		{"everyone, as groups too", "ALL ALL=(ALL:ALL) ALL\n", "everyone", true},
		{"everyone as root", "ALL ALL=ALL\n", "everyone", true},
		{"everyone on one host", "ALL h=(root) ALL\n", "everyone", true},
		{"everyone with a tag", "ALL ALL=(ALL) NOEXEC: ALL\n", "everyone", true},
		{"in a list", "alice, ALL ALL = (ALL) /bin/x, ALL\n", "everyone", true},
		{"by aliases", "User_Alias U = alice, V : V = ALL\nCmnd_Alias C = /bin/x, \\\n ALL\nU ALL=(ALL) C\n", "everyone", true},
		{"an alias that names itself", "User_Alias U = U\nU ALL=(ALL) ALL\n", "everyone", false},
		{"in the second part", "ALL h=/bin/x : ALL=ALL\n", "everyone", true},
		{"one command", "ALL ALL=(ALL) /bin/x\n", "everyone", false},
		{"ALL as an argument", "ALL ALL=(ALL) /bin/x ALL\n", "everyone", false},
		{"as all, one command", "ALL ALL=(ALL, !root) /bin/x\n", "everyone", false},
		{"all but one", "ALL, !bob ALL=(ALL) ALL, !/bin/su\n", "everyone", true},
		{"not all", "!ALL ALL=(ALL) ALL\n", "everyone", false},
		{"twice not", "!!ALL ALL=(ALL) /bin/x, !!ALL\n", "everyone", true},
		{"an alias that is twice not", "User_Alias U = !!ALL\nU ALL=(ALL) ALL\n", "everyone", true},
		{"with an option in quotes", "ALL ALL=(ALL) CWD=\"/a b\" ALL\n", "everyone", true},
		{"with an option between blanks", "ALL ALL = (ALL) CWD = /tmp ALL\n", "everyone", true},
		{"with several options", "ALL ALL = (ALL) CWD\t=/a\\ b TIMEOUT= 5m ROLE = \"a, b:c\\\"\" NOPASSWD : ALL\n", "everyone", true},
		{"with an option and one command", "ALL ALL = (ALL) CWD = /tmp /bin/x ALL\n", "everyone", false},
		{"with an option of the second command", "ALL ALL = /bin/x, TIMEOUT = 5 ALL\n", "everyone", true},
		{"with a parenthesis in quotes", "ALL ALL=(\"a)b\") ALL\n", "everyone", true},
		{"a user whose name is quoted", "\"ALL\" ALL=(ALL) ALL\n", "everyone", false},
		{"a comment", "# ALL ALL=(ALL) ALL\n", "everyone", false},
	} {
		t.Run(tt.key+" "+tt.name, func(t *testing.T) {
			for file, base := range map[string]string{file: "", sudoersDir + "/90-x": stock, sudoersDir + "/old.conf": stock} {
				changes := map[string]string{file: tt.text}
				if base != "" {
					changes[sudoersFile] = base
				}
				s, f := collectOf[Sudo](t, sudoCollector{}, kernelHost(t, changes), false)
				got := said(f, "found", tt.key, s.Found)
				if want := map[bool]string{true: "yes | " + file + ":", false: "no | "}[tt.want]; !strings.HasPrefix(got, want) {
					t.Errorf("%s: got  %s\nwant %s", file, got, want)
				}
			}
		})
	}
}

func TestSudoPAM(t *testing.T) {
	t.Parallel()
	for text, want := range map[string]string{
		"auth include system-auth\n#auth sufficient pam_succeed_if.so uid = 0\n": "no | ",
		"auth sufficient pam_succeed_if.so uid >= 1000\n":                        "yes | /etc/pam.d/sudo:1",
		"\x00": "no | ",
	} {
		s, f := collectOf[Sudo](t, sudoCollector{}, kernelHost(t, map[string]string{sudoPAM: text}), false)
		if got := said(f, "found", "pam_succeed_if", s.Found); !strings.HasPrefix(got, want) {
			t.Errorf("%q: %s", text, got)
		}
	}
	s, f := collectOf[Sudo](t, sudoCollector{}, kernelHost(t, nil).SetError(sudoPAM, fs.ErrPermission), false)
	if got := said(f, "found", "pam_succeed_if", s.Found); got[0] != '?' {
		t.Error(got)
	}
}

// Sudo passes over the files that others can change, so a setting in one does nothing, while a line that must not be there is found in it.
func TestSudoFilesThatSudoDoesNotTrust(t *testing.T) {
	t.Parallel()
	x := sudoersDir + "/x"
	const text = "Defaults timestamp_timeout=0\na ALL=NOPASSWD: ALL\n"
	for name, tt := range map[string]struct {
		perm     uint32
		uid, gid int64
		dir      uint32
		want     string
	}{
		"as visudo leaves it":  {0o440, 0, 0, 0o750, "0 | "},
		"the group of root":    {0o660, 0, 0, 0o770, "0 | "},
		"everybody can write":  {0o442, 0, 0, 0o750, "0, which sudo passes over | "},
		"of a user":            {0o440, 1000, 0, 0o750, "0, which sudo passes over | "},
		"a group can write":    {0o460, 0, 5, 0o750, "0, which sudo passes over | "},
		"a group can read":     {0o440, 0, 5, 0o750, "0 | "},
		"in an open directory": {0o440, 0, 0, 0o777, "0, which sudo passes over | "},
	} {
		m := kernelHost(t, nil).AddDir(sudoersDir, tt.dir, 0, 0).AddFile(x, text, tt.perm, tt.uid, tt.gid)
		s, f := collectOf[Sudo](t, sudoCollector{}, m, false)
		if got := said(f, "defaults", "timestamp_timeout", s.Defaults); !strings.HasPrefix(got, tt.want) {
			t.Errorf("%s: %s", name, got)
		}
		if got := said(f, "found", "nopasswd", s.Found); got != "yes | "+x+":2" {
			t.Errorf("%s: %s", name, got)
		}
	}
}

// A file that sudo passes over in a directory, as others can write there, counts when it is included by its name.
func TestSudoFileThatIsReadTwice(t *testing.T) {
	t.Parallel()
	x := sudoersDir + "/x"
	m := kernelHost(t, map[string]string{sudoersFile: "Defaults timestamp_timeout=0\n#includedir /etc/sudoers.d\n@include /etc/sudoers.d/x\n"}).
		AddDir(sudoersDir, 0o777, 0, 0).AddFile(x, "Defaults timestamp_timeout=5\na ALL=NOPASSWD: ALL\n", 0o440, 0, 0)
	s, f := collectOf[Sudo](t, sudoCollector{}, m, false)
	if got := said(f, "defaults", "timestamp_timeout", s.Defaults); !strings.HasPrefix(got, "0 and 5") {
		t.Error(got)
	}
	if got := said(f, "found", "nopasswd", s.Found); got != "yes | "+x+":2" {
		t.Error(got)
	}
}

func TestSudoAbsent(t *testing.T) {
	t.Parallel()
	s, f := collectOf[Sudo](t, sudoCollector{}, kernelHost(t, map[string]string{sudoersFile: "\x00"}), false)
	if s.Present || len(s.Defaults)+len(s.Found)+len(f.Unknown) != 0 {
		t.Errorf("%+v", f)
	}
}

// A file that cannot be read leaves open what is not found; what is found in another one stays.
func TestSudoThatCannotBeRead(t *testing.T) {
	t.Parallel()
	x := sudoersDir + "/x"
	for _, file := range []string{sudoersFile, sudoersDir, x} {
		m := kernelHost(t, map[string]string{x: "Defaults timestamp_timeout=0\n"}).SetError(file, fs.ErrPermission)
		s, f := collectOf[Sudo](t, sudoCollector{}, m, false)
		if !s.Present {
			t.Errorf("%s: not present", file)
		}
		for _, got := range []string{said(f, "defaults", "timestamp_timeout", s.Defaults), said(f, "found", "nopasswd", s.Found), said(f, "found", "everyone", s.Found), said(f, "found", "not_authenticate", s.Found)} {
			if got[0] != '?' {
				t.Errorf("%s: %s", file, got)
			}
		}
	}
	m := kernelHost(t, map[string]string{sudoersFile: "#includedir /etc/sudoers.d\na ALL=NOPASSWD: ALL\n", x: ""}).SetError(x, fs.ErrPermission)
	s, f := collectOf[Sudo](t, sudoCollector{}, m, false)
	if got := said(f, "found", "nopasswd", s.Found); got != "yes | /etc/sudoers:2" {
		t.Error(got)
	}
}

func TestSudoHasNoSecrets(t *testing.T) {
	t.Parallel()
	const secret = "hunter2"
	_, f := collectOf[Sudo](t, sudoCollector{}, kernelHost(t, map[string]string{
		sudoersFile: "Defaults timestamp_timeout=" + secret + ", !authenticate, passprompt=\"" + secret + "\"\n" + secret + " ALL=NOPASSWD: /bin/mysql -p" + secret + "\nALL ALL=ALL, /bin/" + secret + "\n" +
			"Cmnd_Alias " + strings.ToUpper(secret) + " = /bin/x -p " + secret + "\n",
		sudoPAM: "auth sufficient pam_succeed_if.so user = " + secret + "\n",
	}), false)
	if data, err := json.Marshal(f); err != nil || strings.Contains(strings.ToLower(string(data)), secret) {
		t.Errorf("%s %v", data, err)
	}
}

func FuzzSudoers(f *testing.F) {
	f.Add([]byte("Defaults:a, b !authenticate, timestamp_timeout=0\nUser_Alias A = B, ALL : B = A\nA ALL=(ALL) NOPASSWD: \\\n ALL # x\n#include /etc/sudoers\n@includedir /etc\n\"#a\\"))
	f.Add([]byte(strings.Repeat("User_Alias A = B,B,B,B : B = A,A,A,A\n", 50) + "A ALL=ALL\n"))
	fuzzCollector(f, sudoCollector{}, sudoersFile, "kernel/rocky-9")
}
