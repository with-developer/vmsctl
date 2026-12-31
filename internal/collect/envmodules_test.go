package collect

import (
	"compress/gzip"
	"encoding/json"
	"io"
	"io/fs"
	"maps"
	"os"
	"strings"
	"testing"

	"github.com/with-developer/vmsctl/internal/hostfs"
)

// modulesHost is umaskHost with the packages environment-modules and tcl of Rocky Linux 9, a umask of 077 in each of the three files, and changes; "\x00" and a
// name is a link, "\x00" alone takes a file away. The configuration and the files for the shells are the real ones. In place of modulecmd.tcl there are the lines
// of it that vmsctl asks for, and in place of the interpreter and its library a line each: the rpm database, with the real headers of the two packages, has the
// checksums of these.
func modulesHost(t testing.TB, changes map[string]string) *hostfs.MemFS {
	t.Helper()
	files := loadTree(t, "umask-rocky-9")
	for _, name := range []string{"/etc/bashrc", cshrc} {
		files[name] = strings.ReplaceAll(files[name], "umask 022", "umask 077")
	}
	files["/etc/profile"] += "umask 077\n"
	maps.Copy(files, loadTree(t, "umask-rocky-9-modules"))
	f, err := os.Open("testdata/rocky-9-modules-rpmdb.sqlite.gz")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	z, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	data, err := io.ReadAll(z)
	if err != nil {
		t.Fatal(err)
	}
	files[usualRPMDB] = string(data)
	for _, ext := range []string{"sh", "csh"} { // links of alternatives
		files["/etc/profile.d/modules."+ext] = "\x00/etc/alternatives/modules." + ext
		files["/etc/alternatives/modules."+ext] = "\x00/usr/share/Modules/init/profile." + ext
	}
	files["/usr/bin/tclsh"] = "\x00tclsh8.6"
	files["/home/bob/.bashrc"] = "\n"
	maps.Copy(files, changes)
	m := hostfs.NewMemFS()
	for name, content := range files {
		if target, ok := strings.CutPrefix(content, "\x00"); !ok {
			m.AddFile(name, content, 0o644, 0, 0)
		} else if target != "" {
			m.AddSymlink(name, target)
		}
	}
	return m
}

const modulesDoubt = "what environment-modules prints may set the umask: "

// What each change does was compared with sessions of bash and tcsh in Rocky Linux 9 with environment-modules 5.3.0-3.el9_9: those with "umask 000" get it.
func TestUmaskFilesWithEnvironmentModules(t *testing.T) {
	t.Parallel()
	const (
		prints   = "puts stdout \"umask 000;\"\n"
		initrc   = "/etc/environment-modules/initrc"
		site     = "/etc/environment-modules/siteconfig.tcl"
		rc       = "/etc/environment-modules/rc"
		sh       = "/etc/profile.d/a.sh"
		csh      = "/etc/profile.d/a.csh"
		comments = " has more than comments"
		sets     = " may load a module, or set a variable that changes what the program runs"
		other    = " is not the one that its package brought, by the rpm database"
	)
	stock := loadTree(t, "umask-rocky-9-modules")
	for name, tt := range map[string]struct {
		changes map[string]string
		why     string // "" when the three are 077
	}{
		"as installed":       {nil, ""},
		"no files of a site": {map[string]string{initrc: "\x00", site: "\x00"}, ""},
		"any path":           {map[string]string{"/etc/environment-modules/modulespath": "/x;umask 000\n$(umask 000)\n"}, ""},
		"a comment that goes on in the next line": {map[string]string{initrc: "#%Module5.0\n# a \\\n" + prints}, ""},
		"a comment that names one":                {map[string]string{sh: "# module load x\n#export MODULERCFILE=/x\n"}, ""},
		"other variables":                         {map[string]string{sh: "export EDITOR=vi X=\"$HOME/lib\" Y=${HOME}/y\n", csh: "setenv EDITOR vi\n"}, ""},
		"initrc":                                  {map[string]string{initrc: stock[initrc] + prints}, initrc + comments},
		"initrc after a semicolon":                {map[string]string{initrc: "#%Module5.0\n;" + prints}, initrc + comments},
		"initrc after two backslashes":            {map[string]string{initrc: "#%Module5.0\n# a \\\\\n" + prints}, initrc + comments},
		"initrc after a character of two bytes":   {map[string]string{initrc: "#%Module5.0\n# \x95\\\n" + prints}, initrc + comments},
		"siteconfig.tcl":                          {map[string]string{site: stock[site] + prints}, site + comments},
		"siteconfig.tcl with carriage returns":    {map[string]string{site: "# a\r" + prints}, site + comments},
		"rc":                                      {map[string]string{rc: "#%Module\n" + prints}, rc + comments},
		"rc of a user":                            {map[string]string{"/home/bob/.modulerc": "#%Module\n" + prints}, "/home/bob/.modulerc runs in the sessions of its user"},
		"rc of root":                              {map[string]string{"/root/.modulerc": "#%Module\n"}, "/root/.modulerc runs in the sessions of its user"},
		"rc of a user that a directory has":       {map[string]string{"/home/eve/.modulerc": "#%Module\n"}, "/home/eve/.modulerc runs in the sessions of its user"},
		"rc without a home":                       {map[string]string{"/.modulerc": "#%Module\n"}, "/.modulerc runs in the sessions of its user"},
		"MODULERCFILE for bash":                   {map[string]string{sh: "x=1\nexport MODULERCFILE=/opt/rc\n"}, sh + ":2" + sets},
		"MODULERCFILE for csh":                    {map[string]string{csh: "setenv MODULERCFILE /opt/rc\n"}, csh + ":1" + sets},
		"MODULERCFILE for every login":            {map[string]string{"/etc/environment": "MODULERCFILE=/opt/rc\n"}, "/etc/environment:1" + sets},
		"MODULERCFILE from pam_env":               {map[string]string{"/etc/security/pam_env.conf": "MODULERCFILE DEFAULT=/opt/rc\n"}, "/etc/security/pam_env.conf:1" + sets},
		"another file for pam_env":                {map[string]string{"/etc/pam.d/sshd": "session required pam_env.so conffile=/etc/a.conf envfile=/etc/site.env\n"}, "/etc/pam.d/sshd:1" + sets},
		"one in a line that goes on":              {map[string]string{"/etc/pam.d/sshd": "session required pam_env.so \\\n envfile=/etc/site.env\n"}, "/etc/pam.d/sshd:2" + sets},
		"a file of the user for it":               {map[string]string{"/usr/lib/pam.d/sshd": "session required pam_env.so user_readenv=1\n"}, "/usr/lib/pam.d/sshd:1" + sets},
		"a directory among them":                  {map[string]string{"/etc/pam.d/old/sshd": "session required pam_env.so user_readenv=1\n"}, ""},
		"the SSH server as installed":             {map[string]string{"/etc/ssh/sshd_config": "Include /etc/ssh/sshd_config.d/*.conf\n", "/etc/ssh/sshd_config.d/50-redhat.conf": "Include /etc/crypto-policies/back-ends/opensshserver.config\nAcceptEnv LANG LC_*\n"}, ""},
		"another file for it":                     {map[string]string{"/etc/ssh/sshd_config": "Include /etc/ssh/extra.conf\n"}, "/etc/ssh/sshd_config:1" + sets},
		"any variable of the user":                {map[string]string{"/etc/ssh/sshd_config": "AcceptEnv LANG *\n"}, "/etc/ssh/sshd_config:1" + sets},
		"some variables of the user":              {map[string]string{"/etc/ssh/sshd_config": "acceptenv=\"MOD*\"\n"}, "/etc/ssh/sshd_config:1" + sets},
		"a file with variables of theirs":         {map[string]string{"/etc/ssh/sshd_config": "PermitUserEnvironment yes\n"}, "/etc/ssh/sshd_config:1" + sets},
		"another home, among others":              {map[string]string{csh: "set x=1 home=/opt/h\n"}, csh + ":1" + sets},
		"another home, read-only":                 {map[string]string{csh: "set -r home=/opt/h\n"}, csh + ":1" + sets},
		"what is in the home":                     {map[string]string{csh: "set x=$home/x y=/opt/home\n"}, ""},
		"directories with these names":            {map[string]string{sh: "export FOO=/opt/ml/bin:/x/module BAR=a.ml\n"}, ""},
		"MODULERCFILE that lang.sh exports":       {map[string]string{"/etc/locale.conf": "MODULERCFILE=/opt/rc\n"}, "/etc/locale.conf:1" + sets},
		"MODULERCFILE from the SSH server":        {map[string]string{"/etc/ssh/sshd_config.d/x.conf": "SetEnv MODULERCFILE=/opt/rc\n"}, "/etc/ssh/sshd_config.d/x.conf:1" + sets},
		"MODULERCFILE in a file that is sourced":  {map[string]string{sh: "set -a; . /opt/env; set +a\n", "/opt/env": "MODULERCFILE=/opt/rc\n"}, "/opt/env:1" + sets},
		"MODULES_SITECONFIG":                      {map[string]string{sh: "export MODULES_SITECONFIG=/opt/x\n"}, sh + ":1" + sets},
		"modules that are loaded already":         {map[string]string{sh: "export LOADEDMODULES=x _LMFILES_=/opt/x\n"}, sh + ":1" + sets},
		"MODULEPATH":                              {map[string]string{sh: "export MODULEPATH=/opt/m\n"}, sh + ":1" + sets},
		"another home":                            {map[string]string{sh: "HOME=/opt/h\n"}, sh + ":1" + sets},
		"another home, in csh":                    {map[string]string{csh: "set home = /opt/h\n"}, csh + ":1" + sets},
		"another library of Tcl":                  {map[string]string{sh: "export TCL_LIBRARY=/opt/tcl\n"}, sh + ":1" + sets},
		"another library for the loader":          {map[string]string{csh: "setenv LD_PRELOAD /opt/x.so\n"}, csh + ":1" + sets},
		"variables whose names are not told":      {map[string]string{csh: "setenv $x /opt/rc\n"}, csh + ":1" + sets},
		"variables that a file names":             {map[string]string{sh: "export $(cat /opt/env)\n"}, ""}, // see below
		"names in a function":                     {map[string]string{sh: "f() { local \"$1\"; printf -v \"$1\" %s x; declare -F $1; }\n"}, ""},
		"names that are exported":                 {map[string]string{sh: "f() { set -a\nread -r $1 < /opt/env\n}\n"}, sh + ":2" + sets},
		"a module":                                {map[string]string{"/etc/profile.d/z.sh": "module load x\n"}, "/etc/profile.d/z.sh:1" + sets},
		"a module by its short name":              {map[string]string{"/etc/profile.d/z.csh": "ml x\n"}, "/etc/profile.d/z.csh:1" + sets},
		"something in csh that nobody can tell":   {map[string]string{csh: "source `cat /x`\n"}, "vmsctl cannot tell all that /etc/csh.cshrc does"},
		"another modulecmd.tcl":                   {map[string]string{modulesCommand: stock[modulesCommand] + prints}, modulesCommand + other},
		"another file for bash":                   {map[string]string{modulesInitDir + "/bash": stock[modulesInitDir+"/bash"] + "x=1\n"}, modulesInitDir + "/bash" + other},
		"another tclsh":                           {map[string]string{"/usr/bin/tclsh": "\x00/opt/tclsh", "/opt/tclsh": "#!/bin/sh\n"}, "/usr/bin/tclsh" + other},
		"another init.tcl":                        {map[string]string{"/usr/share/tcl8.6/init.tcl": prints}, "/usr/share/tcl8.6/init.tcl" + other},
		"no rpm database":                         {map[string]string{usualRPMDB: "\x00"}, "no rpm database says which files the package environment-modules brought"},
		"homes that are not all in /etc/passwd":   {map[string]string{"/etc/passwd": "root:x:0:0::/root:/bin/bash\n+::::::\n"}, "/etc/passwd:2"},
		"a line of /etc/passwd that is not one":   {map[string]string{"/etc/passwd": "root:x:0:0::/root:/bin/bash\nbob\n"}, "/etc/passwd:2"},
		"a home with .. in it":                    {map[string]string{"/etc/passwd": "bob:x:1000:1000::/home/../x:/bin/bash\n"}, "/home/../x: a home directory with .."},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			u, f := collectOf[UmaskFiles](t, umaskFilesCollector{}, modulesHost(t, tt.changes), true)
			if name == "variables that a file names" { // the shell files say so themselves, or the variable is found
				if len(u.Settings) != 0 {
					t.Errorf("%v", u.Settings)
				}
				return
			}
			why := ""
			for _, s := range f.Skipped {
				if after, ok := strings.CutPrefix(s, modulesDoubt); ok {
					why = after
				}
			}
			for _, file := range []string{"/etc/bashrc", "/etc/profile", cshrc} {
				got := said(f, "settings", file, u.Settings)
				if tt.why == "" && !strings.HasPrefix(got, "077 | "+file) || tt.why != "" && !strings.HasPrefix(got, "? ") {
					t.Errorf("%s: %s", file, got)
				}
			}
			if tt.why == "" && why != "" || !strings.Contains(why, tt.why) {
				t.Errorf("got  %s\nwant %s", why, tt.why)
			}
		})
	}
}

func TestUmaskFilesWithModulesThatCannotBeLookedAt(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"/etc/environment-modules/initrc", "/home/bob/.modulerc", "/etc/environment", "/etc/passwd", modulesCommand, usualRPMDB} {
		u, f := collectOf[UmaskFiles](t, umaskFilesCollector{}, modulesHost(t, nil).SetError(name, fs.ErrPermission), true)
		if len(u.Settings) != 0 || len(f.Unknown) != 3 {
			t.Errorf("%s: %v, %v", name, u.Settings, f.Skipped)
		}
	}
	// In a mounted root, a home that is not there may be on another file system.
	changes := map[string]string{"/home/bob/.bashrc": "\x00"}
	u, f := collectOf[UmaskFiles](t, umaskFilesCollector{}, modulesHost(t, changes).AddDir("/home", 0o755, 0, 0), false)
	if len(u.Settings) != 0 {
		t.Errorf("without homes: %v, %v", u.Settings, f.Skipped)
	}
	// The files of accounts that a directory service has are not looked for, and the evidence says so.
	changes = map[string]string{"/etc/nsswitch.conf": "passwd: files ldap\n"}
	if u, f = collectOf[UmaskFiles](t, umaskFilesCollector{}, modulesHost(t, changes), true); len(u.Settings) != 3 || len(f.Notes) != 1 {
		t.Errorf("with LDAP: %v, %v", u.Settings, f.Notes)
	}
}

// A umask that is wrong for certain fails, whatever environment-modules prints, and the text of the files stays there.
func TestUmaskFilesWithModulesAndOthers(t *testing.T) {
	t.Parallel()
	u, _ := collectOf[UmaskFiles](t, umaskFilesCollector{}, modulesHost(t, map[string]string{"/etc/bashrc": "umask 022\n", "/etc/environment-modules/rc": "x\n"}), true)
	if got := u.Settings["/etc/bashrc"]; got.Value != "022" || u.Settings["/etc/profile"].Explicit {
		t.Errorf("%+v", u.Settings)
	}
	for _, tt := range []struct {
		changes map[string]string
		want    string
	}{
		{map[string]string{"/etc/profile.d/z.sh": "d=/opt/PLANTED\n. $d/env\n", "/opt/PLANTED/env": "export MODULERCFILE=PLANTED\n"}, "/etc/profile.d/z.sh:2: $d/env:1 may load a module"},
		{map[string]string{"/etc/environment-modules/initrc": "PLANTED\n"}, "initrc has more than comments"},
	} {
		_, f := collectOf[UmaskFiles](t, umaskFilesCollector{}, modulesHost(t, tt.changes), true)
		if data, err := json.Marshal(f); err != nil || strings.Contains(string(data), "PLANTED") || !strings.Contains(string(data), tt.want) {
			t.Errorf("%s, %v", data, err)
		}
	}
}

func FuzzTclComments(f *testing.F) {
	for _, s := range []string{"# a\n", "# a \\\nputs x\n", ";;# a\\\\\nx", "#\r\nx", "#\\\r\nx", "\\\n# a"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, script string) {
		// Whatever is left once the comments are cut line by line is a command, or it is in a comment that goes on.
		if onlyTclComments(script) && !strings.Contains(script, "\\") {
			for line := range strings.Lines(strings.ReplaceAll(script, "\r", "\n")) {
				if line = strings.TrimLeft(line, " \t\n\v\f;"); line != "" && line[0] != '#' {
					t.Errorf("%q", line)
				}
			}
		}
	})
}
