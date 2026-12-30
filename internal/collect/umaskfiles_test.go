package collect

import (
	"encoding/json"
	"io/fs"
	"maps"
	"strings"
	"testing"

	"github.com/with-developer/vmsctl/internal/hostfs"
)

// umaskHost is the startup files of Rocky Linux 9 with tcsh, with changes: the text of a file, or "\x00" and what replaces "umask 022" in it.
func umaskHost(t testing.TB, changes map[string]string) *hostfs.MemFS {
	t.Helper()
	files := loadTree(t, "umask-rocky-9")
	for name, text := range changes {
		if with, ok := strings.CutPrefix(text, "\x00"); ok {
			text = strings.ReplaceAll(files[name], "umask 022", with)
		}
		files[name] = text
	}
	m := hostfs.NewMemFS()
	for name, text := range files {
		m.AddFile(name, text, 0o644, 0, 0)
	}
	return m
}

// The values that bash 5.1 and tcsh 6.22 of Rocky Linux 9 take were compared with these.
func TestUmaskFiles(t *testing.T) {
	t.Parallel()
	const bashrc, profile, csh, login, extra, cshExtra = "/etc/bashrc", "/etc/profile", "/etc/csh.cshrc", "/etc/csh.login", "/etc/profile.d/x.sh", "/etc/profile.d/x.csh"
	const none, cannot = " | the file sets no umask", "? "
	for name, tt := range map[string]struct {
		file    string
		changes map[string]string
		want    string // the value and the source, or a "?"
	}{
		"bashrc as installed":  {bashrc, nil, "022 | /etc/bashrc:69"},
		"profile as installed": {profile, nil, none},
		"csh as installed":     {csh, nil, "022 | /etc/csh.cshrc:7"},
		"bashrc with 077":      {bashrc, map[string]string{bashrc: "\x00umask 077"}, "077 | /etc/bashrc:69"},
		"csh with 077":         {csh, map[string]string{csh: "\x00umask 077"}, "077 | /etc/csh.cshrc:7"},

		"077":                            {profile, map[string]string{profile: "umask 077\n"}, "077 | /etc/profile:1"},
		"0077":                           {profile, map[string]string{profile: "umask 0077\n"}, "077 | /etc/profile:1"},
		"77":                             {profile, map[string]string{profile: "umask 77\n"}, "077 | /etc/profile:1"},
		"a symbolic mode":                {profile, map[string]string{profile: "umask u=rwx,g=,o=\n"}, "077 | /etc/profile:1"},
		"a mode for the group":           {profile, map[string]string{profile: "umask u=rwx,g=rx,o=\n"}, "symbolic | /etc/profile:1"},
		"a mode that changes a part":     {profile, map[string]string{profile: "umask o=\n"}, cannot},
		"quoted":                         {profile, map[string]string{profile: "umask '077'\n"}, "077 | /etc/profile:1"},
		"027":                            {profile, map[string]string{profile: "umask 027\n"}, "027 | /etc/profile:1"},
		"stricter for the user":          {profile, map[string]string{profile: "umask 0177\n"}, "177 | /etc/profile:1"},
		"a comment":                      {profile, map[string]string{profile: "# umask 077\n"}, none},
		"printed":                        {profile, map[string]string{profile: "umask\numask -S\necho umask 077\n"}, none},
		"in a child of the shell":        {profile, map[string]string{profile: "(umask 077)\n"}, none},
		"in a here-document":             {profile, map[string]string{profile: "cat <<X\numask 077\nX\n"}, none},
		"a variable":                     {profile, map[string]string{profile: "umask $M\n"}, cannot},
		"eval":                           {profile, map[string]string{profile: "umask 077\neval 'x=1'\n"}, "077 | /etc/profile:1"},
		"eval of what a command prints":  {profile, map[string]string{profile: "umask 077\neval \"$(cat /etc/x)\"\n"}, cannot},
		"the name that a command prints": {profile, map[string]string{profile: "umask 077\n. $(cat /etc/x)\n"}, cannot},
		"what a command prints":          {profile, map[string]string{profile: "umask 077\nsource <(cat /etc/x)\n"}, cannot},
		"after an exec":                  {profile, map[string]string{profile: "exec /usr/bin/menu\numask 077\n"}, cannot},
		"CRLF":                           {profile, map[string]string{profile: "umask 077\r\n"}, cannot},
		"a later one":                    {profile, map[string]string{profile: "umask 077\numask 022\n"}, "022 | /etc/profile:2"},
		"an earlier one":                 {profile, map[string]string{profile: "umask 022\numask 077\n"}, "022 | /etc/profile:1"},
		"one for root":                   {profile, map[string]string{profile: "if [ $UID -gt 199 ]; then\n umask 077\nelse\n umask 022\nfi\n"}, "022 | /etc/profile:4"},
		"a condition":                    {profile, map[string]string{profile: "[ `umask` -eq 0 ] && umask 077\n"}, "077 | /etc/profile:1"},
		"after a return":                 {profile, map[string]string{profile: "return\numask 077\n"}, cannot},
		"after a return of some":         {profile, map[string]string{profile: "[ -n \"$X\" ] && return\numask 077\n"}, cannot},
		"after an exec of some":          {profile, map[string]string{profile: "if [ -n \"$X\" ]; then exec /usr/bin/menu; fi\numask 077\n"}, cannot},
		"both ways return":               {profile, map[string]string{profile: "if [ -n \"$X\" ]; then return; else return; fi\numask 077\n"}, cannot},
		"after an exec in another file":  {profile, map[string]string{profile: ". /etc/x\numask 077\n", "/etc/x": "exec /usr/bin/menu\n"}, cannot},
		"after a syntax error":           {profile, map[string]string{profile: "if true; then\n fi fi\numask 077\n"}, cannot},
		"another one after a return":     {profile, map[string]string{profile: "return\numask 022\n"}, "022 | /etc/profile:2"},
		"a function":                     {profile, map[string]string{profile: "f() { umask 077; }\n"}, cannot},
		"if false":                       {profile, map[string]string{profile: "if false; then umask 077; fi\n"}, cannot},
		"a value nobody knows, and 02":   {profile, map[string]string{profile: "umask $M\numask 02\n"}, "002 | /etc/profile:2"},
		"many": {profile, map[string]string{profile: strings.Repeat("umask 077\n", 5)},
			"077 | /etc/profile:1, /etc/profile:2, /etc/profile:3 and 2 more"},

		"bashrc, for a login shell":     {bashrc, map[string]string{bashrc: "if shopt -q login_shell; then umask 077; fi\n"}, cannot},
		"bashrc, for a login shell, 02": {bashrc, map[string]string{bashrc: "umask 077\nif shopt -q login_shell; then umask 02; fi\n"}, "002 | /etc/bashrc:2"},
		"profile, for another shell":    {profile, map[string]string{profile: "if ! shopt -q login_shell; then umask 077; fi\n"}, cannot},
		"profile, without a prompt":     {profile, map[string]string{profile: "[ \"$PS1\" ] || umask 077\n"}, cannot},

		"077 in profile.d only":        {profile, map[string]string{extra: "umask 077\n"}, none},
		"022 in profile.d":             {bashrc, map[string]string{bashrc: "\x00umask 077", extra: "umask 022\n"}, "022 | /etc/profile.d/x.sh:1"},
		"022 in profile.d for profile": {profile, map[string]string{profile: "umask 077\nfor i in /etc/profile.d/*.sh; do\n. \"$i\"\ndone\n", extra: "umask 022\n"}, "022 | /etc/profile.d/x.sh:1"},
		"022 in bashrc for profile":    {profile, map[string]string{profile: "umask 077\n. /etc/bashrc\n"}, "077 | /etc/profile:1"},
		"022 in a file for csh":        {bashrc, map[string]string{bashrc: "\x00umask 077", cshExtra: "umask 022\n"}, "077 | /etc/bashrc:69"},

		"a file by a variable":        {profile, map[string]string{profile: "umask 077\nd=/etc/site\n. $d/x\n", "/etc/site/x": "umask 022\n"}, "022 | /etc/profile:3: $d/x:1"},
		"077 there":                   {profile, map[string]string{profile: "d=/etc/site\n. $d/x\n", "/etc/site/x": "umask 077\n"}, none},
		"a loop over a directory":     {profile, map[string]string{profile: "umask 077\nfor i in /etc/site/*; do . $i; done\n", "/etc/site/x": "umask 022\n"}, "022 | /etc/site/x:1"},
		"for bashrc":                  {bashrc, map[string]string{bashrc: "umask 077\nfor i in /etc/site/*; do . $i; done\n", "/etc/site/x": "umask 022\n"}, "022 | /etc/site/x:1"},
		"a file that a command names": {profile, map[string]string{profile: "umask 077\n. \"$(cat /etc/x)\"/y\n"}, cannot},
		"text in a variable":          {profile, map[string]string{profile: "umask 077\nx='umask 022'\neval \"$x\"\n"}, cannot},
		"text that reads a file":      {profile, map[string]string{profile: "umask 077\nx='. /etc/x'\neval \"$x\"\n", "/etc/x": "umask 022\n"}, cannot},
		"text that calls a function":  {profile, map[string]string{profile: "f() { umask 022; }\numask 077\nx=f\neval \"$x\"\n"}, "022 | /etc/profile:1"},
		"text with a name in it":      {profile, map[string]string{profile: "umask 077\nx='$u 022'\nu=umask\neval \"$x\"\n"}, cannot},
		"text before each prompt":     {profile, map[string]string{profile: "umask 077\nPROMPT_COMMAND='. /etc/x'\n", "/etc/x": "umask 022\n"}, cannot},
		"a trap that reads a file":    {profile, map[string]string{profile: "umask 077\ntrap '. /etc/x' DEBUG\n", "/etc/x": "umask 022\n"}, cannot},
		"text for Perl":               {profile, map[string]string{profile: "umask 077\ntrap 'perl -e \"print $x . 1\"' USR1\n"}, "077 | /etc/profile:1"},
		"text, in an if":              {profile, map[string]string{profile: "umask 077\ntrap 'if true; then A=1 builtin . /etc/x; fi' USR1\n"}, cannot},
		"text, in quotes":             {profile, map[string]string{profile: "umask 077\ntrap 'cd /; \"source\" /etc/x' USR1\n"}, cannot},
		"what bashrc evaluates":       {profile, map[string]string{profile: "umask 077\n. /etc/bashrc\n", bashrc: "umask 022\neval \"$(cat /etc/x)\"\n"}, "077 | /etc/profile:1"},
		"local or typeset":            {profile, map[string]string{profile: "umask 077\nshow() {\ncommand -v local >/dev/null && local _d=local ||\n typeset _d=typeset\n$_d n=0 where=\"$HOME/x\"\n$_d more=\"$where/y\"\n}\nshow 1>&2\nunset show\n"}, "077 | /etc/profile:1"},
		"local or umask":              {profile, map[string]string{profile: "umask 077\nshow() {\n[ -n \"$X\" ] && d=local || d=umask\n$d 022\n}\nshow\n"}, cannot},
		"another name for it":         {profile, map[string]string{profile: "umask 077\nu=umask\n$u 022\n"}, cannot},
		"an alias":                    {profile, map[string]string{profile: "umask 077\nalias u=umask\n"}, cannot},
		"a trap":                      {profile, map[string]string{profile: "umask 077\ntrap 'umask 022' USR1\n"}, cannot},
		"its value in a variable":     {profile, map[string]string{profile: "umask 077\nold=$(umask)\n"}, "077 | /etc/profile:1"},
		"a file of the user":          {profile, map[string]string{profile: "umask 077\n. $HOME/.x\n. ~/.y\n"}, "077 | /etc/profile:1"},

		"csh, a quoted name":                        {csh, map[string]string{csh: "umask 077\nsource \"/etc/x\"\n", "/etc/x": "umask 022\n"}, "022 | /etc/x:1"},
		"csh, a variable":                           {csh, map[string]string{csh: "umask 077\nset d = /etc\nsource $d/x\n"}, cannot},
		"csh, eval of a source":                     {csh, map[string]string{csh: "umask 077\neval \"source /etc/x\"\n"}, cannot},
		"csh, eval of a command":                    {csh, map[string]string{csh: "umask 077\neval `cat /etc/x`\n"}, cannot},
		"csh, eval of the colors":                   {csh, map[string]string{csh: "umask 077\neval \"`/usr/bin/dircolors -c /etc/DIR_COLORS`\"\n"}, "077 | /etc/csh.cshrc:1"},
		"csh, a name with a blank":                  {csh, map[string]string{csh: "umask 077\nsource \"/etc/my file\"\n"}, cannot},
		"csh, another user's file":                  {csh, map[string]string{csh: "umask 077\nsource ~bob/x\n"}, cannot},
		"csh, 1077":                                 {csh, map[string]string{csh: "umask 1077\n"}, cannot},
		"csh, many":                                 {csh, map[string]string{csh: strings.Repeat("umask 077\n", maxUserStatements) + "umask 022\n"}, cannot},
		"csh, a loop":                               {csh, map[string]string{csh: "umask 077\nforeach f ( /opt/a/*.rc /opt/b )\nsource $f\nend\n", "/opt/a/x.rc": "umask 022\n"}, "022 | /opt/a/x.rc:1"},
		"csh, after a loop":                         {csh, map[string]string{csh: "umask 077\nforeach f ( /opt/a/*.rc )\nend\nset f = /opt/b\nsource $f\n", "/opt/b": "umask 022\n"}, cannot},
		"csh, set in a loop":                        {csh, map[string]string{csh: "umask 077\nforeach f ( /opt/a/*.rc )\nset f = /opt/b\nsource $f\nend\n", "/opt/b": "umask 022\n"}, cannot},
		"csh, a long loop":                          {csh, map[string]string{csh: "umask 077\nforeach f ( " + strings.Repeat("/opt/a ", 200) + ")\nsource $f\nend\n"}, cannot},
		"csh, a file of the user":                   {csh, map[string]string{csh: "umask 077\nsource ~/.x\nif ( -r $home/.y ) source $home/.y\n"}, "077 | /etc/csh.cshrc:1"},
		"csh, 022 in csh.login":                     {csh, map[string]string{csh: "umask 077\n", login: "umask 022\n"}, "022 | /etc/csh.login:1"},
		"csh, 022 in profile.d":                     {csh, map[string]string{csh: "umask 077\n", cshExtra: "umask 022\n"}, "022 | /etc/profile.d/x.csh:1"},
		"csh, 022 in csh.local":                     {csh, map[string]string{csh: "umask 077\n", "/etc/profile.d/csh.local": "umask 022\n"}, "022 | /etc/profile.d/csh.local:1"},
		"csh, 077 in csh.login":                     {csh, map[string]string{csh: "# none\n", login: "umask 077\n"}, none},
		"csh, a file that it reads":                 {csh, map[string]string{csh: "umask 077\nsource /opt/site/csh.rc\n", "/opt/site/csh.rc": "umask 022\n"}, "022 | /opt/site/csh.rc:1"},
		"csh, a symbolic mode":                      {csh, map[string]string{csh: "umask u=rwx,g=,o=\n"}, cannot},
		"csh, quoted":                               {csh, map[string]string{csh: "umask '077'\n"}, cannot},
		"csh, CRLF":                                 {csh, map[string]string{csh: "umask 077\r\n"}, cannot},
		"csh, after exit":                           {csh, map[string]string{csh: "exit\numask 077\n"}, cannot},
		"csh, after exit on a line":                 {csh, map[string]string{csh: "setenv A b; exit\numask 077\n"}, cannot},
		"csh, in the background":                    {csh, map[string]string{csh: "umask 077 &\n"}, cannot},
		"csh, in a child":                           {csh, map[string]string{csh: "(umask 077)\n"}, cannot},
		"csh, a wrong if":                           {csh, map[string]string{csh: "if ($uid > 199) then umask 077\n"}, cannot},
		"csh, if on a line":                         {csh, map[string]string{csh: "if ($uid > 199) umask 077\n"}, "077 | /etc/csh.cshrc:1"},
		"csh, after a variable that may not be set": {csh, map[string]string{csh: "setenv LD_LIBRARY_PATH $LD_LIBRARY_PATH:/x\numask 077\n"}, cannot},
		"csh, after a file that is not there":       {csh, map[string]string{csh: "source /nonexistent\numask 077\n"}, cannot},
		"csh, after a directory that is not there":  {csh, map[string]string{csh: "cd /nonexistent\numask 077\n"}, cannot},
		"csh, after a wrong limit":                  {csh, map[string]string{csh: "limit bogus 1\numask 077\n"}, cannot},
		"csh, after an open quote":                  {csh, map[string]string{csh: "echo \"x\numask 077\n"}, cannot},
		"csh, after a value for history":            {csh, map[string]string{csh: "set history=abc\numask 077\n"}, cannot},
		"csh, after a wrong assignment":             {csh, map[string]string{csh: "set x =a\numask 077\n"}, cannot},
		"csh, after a user that is not there":       {csh, map[string]string{csh: "set x=~nosuch\numask 077\n"}, cannot},
		"csh, after a wrong name":                   {csh, map[string]string{csh: "setenv A-B a\numask 077\n"}, cannot},
		"csh, after no entry of the stack":          {csh, map[string]string{csh: "set x==5\numask 077\n"}, cannot},
		"csh, after a wrong umask":                  {csh, map[string]string{csh: "umask 1000\numask 077\n"}, cannot},
		"csh, after an else on its own":             {csh, map[string]string{csh: "else\numask 077\n"}, cannot},
		"csh, after a condition with a variable":    {csh, map[string]string{csh: "if ($nosuch == 1) then\nendif\numask 077\n"}, cannot},
		"csh, after a condition without blanks":     {csh, map[string]string{csh: "if (`umask`==0) then\nendif\numask 077\n"}, cannot},
		"csh, after a second else":                  {csh, map[string]string{csh: "if ($uid == 0) then\nelse\nelse\numask 077\n"}, cannot},
		"csh, after what is harmless":               {csh, map[string]string{csh: "# x\n\nset history=1000\nset x = /a:b\nsetenv EDITOR vi;\nif ($uid > 199 && \"`/usr/bin/id -gn`\" == \"`/usr/bin/id -un`\") then\nset y=1\nelse if ( ! $?prompt ) then\nelse\numask 0077\nendif\nendif\numask 077\n"}, "077 | /etc/csh.cshrc:10, /etc/csh.cshrc:13"},
		"csh, again after an error":                 {csh, map[string]string{csh: "umask 077\ncd /nonexistent\numask 077\n"}, "077 | /etc/csh.cshrc:1, /etc/csh.cshrc:3"},
		"csh, 022 after an error":                   {csh, map[string]string{csh: "umask 077\ncd /nonexistent\numask 022\n"}, "022 | /etc/csh.cshrc:3"},
		"csh, in an if, and again":                  {csh, map[string]string{csh: "if ($uid == 0) then\numask 077\nendif\ncd /nonexistent\numask 077\n"}, cannot},
		"csh, a condition that fails":               {csh, map[string]string{csh: "if ($nosuch > 1) umask 077\n"}, cannot},
		"csh, printed":                              {csh, map[string]string{csh: "umask\n"}, none},
	} {
		t.Run(name, func(t *testing.T) {
			u, f := collectOf[UmaskFiles](t, umaskFilesCollector{}, umaskHost(t, tt.changes), false)
			got := strings.Replace(said(f, "settings", tt.file, u.Settings), tt.file+": ", "", 1)
			if got != tt.want && (tt.want != cannot || !strings.HasPrefix(got, cannot)) {
				t.Errorf("got  %s\nwant %s", got, tt.want)
			}
			for file := range u.Settings {
				if got := said(f, "settings", file, u.Settings); file != tt.file && tt.changes[file] == "" && strings.HasPrefix(got, "?") {
					t.Errorf("%s too: %s", file, got)
				}
			}
		})
	}
}

func TestUmaskFilesThatSessionsCannotRead(t *testing.T) {
	t.Parallel()
	const bashrc = "/etc/bashrc"
	good := map[string]string{bashrc: "umask 077\n"}
	with := func(more map[string]string) map[string]string {
		out := maps.Clone(good)
		maps.Copy(out, more)
		return out
	}
	missing := hostfs.NewMemFS().AddDir("/etc", 0o755, 0, 0)
	for name, tt := range map[string]struct {
		m    *hostfs.MemFS
		want string
	}{
		"no file":                     {missing, " | /etc/bashrc: there is no such file"},
		"not every user can read it":  {umaskHost(t, good).AddFile(bashrc, "umask 077\n", 0o600, 0, 0), " | /etc/bashrc: not every user can read the file"},
		"vmsctl cannot read it":       {umaskHost(t, good).SetError(bashrc, fs.ErrPermission), "? "},
		"a file that it reads cannot": {umaskHost(t, with(map[string]string{bashrc: "umask 077\nfor i in /etc/profile.d/*.sh; do . $i; done\n"})).SetError("/etc/profile.d/less.sh", fs.ErrPermission), "? "},
		"nor one by a variable":       {umaskHost(t, map[string]string{bashrc: "umask 077\nd=/etc/site\n. $d/x\n", "/etc/site/x": "umask 022\n"}).SetError("/etc/site/x", fs.ErrPermission), "? "},
		"nor one of a loop":           {umaskHost(t, map[string]string{bashrc: "umask 077\nfor i in /etc/site/*; do . $i; done\n", "/etc/site/x": "umask 022\n"}).SetError("/etc/site/x", fs.ErrPermission), "? "},
	} {
		u, f := collectOf[UmaskFiles](t, umaskFilesCollector{}, tt.m, false)
		if got := said(f, "settings", bashrc, u.Settings); !strings.HasPrefix(got, tt.want) {
			t.Errorf("%s: %s, want %s", name, got, tt.want)
		}
	}
}

// Of these files nothing comes out but umasks, names of files and numbers of lines.
func TestUmaskFilesTellNoSecret(t *testing.T) {
	t.Parallel()
	text := "export TOKEN=PLANTED\nsetenv TOKEN PLANTED\numask PLANTED\numask 022 PLANTED\numask 0PLANTED\numask $(PLANTED)\numask u=PLANTED\n" +
		"eval 'umask 022 PLANTED'\numask 022; curl -H 'Authorization: PLANTED' https://x.example\nsource \"/opt/$PLANTED\"\numask `cat PLANTED`\n"
	m := umaskHost(t, map[string]string{"/etc/bashrc": text, "/etc/profile": text, cshrc: text, "/etc/csh.login": text, "/etc/profile.d/x.csh": text, "/etc/profile.d/x.sh": text})
	u, f := collectOf[UmaskFiles](t, umaskFilesCollector{}, m, false)
	data, err := json.Marshal(f)
	if err != nil || strings.Contains(string(data), "PLANTED") || len(u.Settings) != 3 {
		t.Errorf("%s, %v", data, err)
	}
}

func FuzzUmaskBashFile(f *testing.F) {
	addShellSeeds(f)
	fuzzCollector(f, umaskFilesCollector{}, "/etc/bashrc", "umask-rocky-9")
}

func FuzzUmaskCshFile(f *testing.F) {
	f.Add([]byte("if ( `umask` == 0 ) umask 077\nsource /etc/csh.cshrc\nexit\numask 022;\n"))
	fuzzCollector(f, umaskFilesCollector{}, cshrc, "umask-rocky-9")
}
