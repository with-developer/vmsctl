package collect

import (
	"fmt"
	"strings"
	"testing"

	"github.com/with-developer/vmsctl/internal/hostfs"
)

func shellEnv(t *testing.T, m *hostfs.MemFS) *ShellEnv {
	t.Helper()
	f, err := collect(t, shellEnvCollector{}, m)
	if err != nil {
		t.Fatal(err)
	}
	if !f.Complete {
		t.Fatalf("incomplete: %v", f.Skipped)
	}
	return f.Value.(*ShellEnv)
}

func TestShellEnvStockRocky9(t *testing.T) {
	t.Parallel()
	env := shellEnv(t, fixtureFS(t, "rocky-9"))
	if len(env.TMOUT) != 0 {
		t.Errorf("stock Rocky 9 sets no TMOUT, got %+v", env.TMOUT)
	}
	// bashrc: [ `umask` -eq 0 ] && umask 022
	if len(env.Umask) != 1 || env.Umask[0].Value != "022" || env.Umask[0].Source != "/etc/bashrc:69" {
		t.Errorf("umask = %+v", env.Umask)
	}
	// pathmunge() assigns PATH inside if blocks.
	for _, p := range env.Path {
		if !p.Conditional {
			t.Errorf("PATH assignment %+v should be marked conditional", p)
		}
	}
}

func TestShellEnvStockDebian12(t *testing.T) {
	t.Parallel()
	env := shellEnv(t, fixtureFS(t, "debian-12"))
	if len(env.TMOUT) != 0 || len(env.Path) == 0 {
		t.Errorf("tmout %+v path %+v", env.TMOUT, env.Path)
	}
}

// profileLoop is how stock /etc/profile files source /etc/profile.d.
const profileLoop = "if [ -d /etc/profile.d ]; then\n  for i in /etc/profile.d/*.sh; do\n    if [ -r $i ]; then\n      . $i\n    fi\n  done\nfi\n"

func TestShellEnvHardened(t *testing.T) {
	t.Parallel()
	m := hostfs.NewMemFS().
		AddFile("/etc/profile", "umask 027\nif [ \"$(id -u)\" -ne 0 ]; then\n  umask 002\nfi\nexport PATH=.:/usr/bin\n"+profileLoop, 0o644, 0, 0).
		AddFile("/etc/profile.d/autologout.sh", "TMOUT=600\nreadonly TMOUT\nexport TMOUT\n", 0o644, 0, 0).
		AddFile("/root/.bash_profile", "if [ -f ~/.bashrc ]; then . ~/.bashrc; fi\n", 0o644, 0, 0).
		AddFile("/root/.bashrc", "declare -r TMOUT=300\nPATH=$PATH:/root/bin\n", 0o644, 0, 0)
	env := shellEnv(t, m)
	if len(env.Umask) != 2 || env.Umask[0].Conditional || !env.Umask[1].Conditional || env.Umask[1].Value != "002" {
		t.Errorf("umask = %+v", env.Umask)
	}
	if len(env.TMOUT) != 2 || env.TMOUT[0].Value != "600" ||
		env.TMOUT[1].Value != "300" || !env.TMOUT[1].Readonly || env.TMOUT[1].Source != "/root/.bashrc:1" {
		t.Errorf("tmout = %+v", env.TMOUT)
	}
	// readonly TMOUT makes the later declare -r fail.
	if e := env.Effective["TMOUT"]; e.Value != "600" {
		t.Errorf("effective = %+v", e)
	}
	if len(env.Path) != 2 || env.Path[0].Value != ".:/usr/bin" || env.Path[1].Value != "$PATH:/root/bin" {
		t.Errorf("path = %+v", env.Path)
	}
}

// Debian 13 and Ubuntu 26.04 source /etc/profile.d through run-parts.
func TestShellEnvRunParts(t *testing.T) {
	t.Parallel()
	for _, distro := range []string{"debian-13", "ubuntu-26.04"} {
		t.Run(distro, func(t *testing.T) {
			if env := shellEnv(t, fixtureFS(t, distro)); len(env.TMOUT) != 0 {
				t.Errorf("stock: tmout %+v", env.TMOUT)
			}
			m := fixtureFS(t, distro).
				AddFile("/etc/profile.d/autologout.sh", "TMOUT=600\nreadonly TMOUT\nexport TMOUT\n", 0o644, 0, 0)
			env := shellEnv(t, m)
			if len(env.TMOUT) != 1 || env.TMOUT[0].Source != "/etc/profile.d/autologout.sh:1" || env.Effective["TMOUT"].Value != "600" {
				t.Errorf("hardened: tmout %+v, effective %+v", env.TMOUT, env.Effective)
			}
		})
	}
}

// The files run-parts --list prints, measured on Debian 13: names matching
// the regex, regular files or links to them, in C-locale order.
func TestShellEnvRunPartsSelection(t *testing.T) {
	t.Parallel()
	profile := "for i in $(run-parts --list --regex '^[a-zA-Z0-9_][a-zA-Z0-9._-]*\\.sh$' /etc/profile.d); do\n  if [ -r $i ]; then\n    . $i\n  fi\ndone\n"
	m := hostfs.NewMemFS().
		AddFile("/etc/profile", profile, 0o644, 0, 0).
		AddFile("/etc/profile.d/a.sh", "TMOUT=900\n", 0o644, 0, 0).
		AddFile("/etc/profile.d/B.sh", "TMOUT=300\n", 0o644, 0, 0).
		AddFile("/etc/profile.d/.hidden.sh", "TMOUT=1\n", 0o644, 0, 0).
		AddFile("/etc/profile.d/noext", "TMOUT=2\n", 0o644, 0, 0).
		AddDir("/etc/profile.d/dir.sh", 0o755, 0, 0).
		AddFile("/srv/timeout", "TMOUT=700\n", 0o644, 0, 0).
		AddSymlink("/etc/profile.d/c.sh", "/srv/timeout").
		AddSymlink("/etc/profile.d/gone.sh", "/nonexistent")
	env := shellEnv(t, m)
	var got []string
	for _, v := range env.TMOUT {
		got = append(got, v.Value+"@"+v.Source)
	}
	want := []string{"300@/etc/profile.d/B.sh:1", "900@/etc/profile.d/a.sh:1", "700@/etc/profile.d/c.sh:1"}
	if strings.Join(got, " ") != strings.Join(want, " ") {
		t.Errorf("tmout = %v, want %v", got, want)
	}

	// Without --regex, run-parts takes names of letters, digits, _ and -.
	m = hostfs.NewMemFS().
		AddFile("/etc/profile", "for i in $(run-parts --list /etc/profile.d); do . $i; done\n", 0o644, 0, 0).
		AddFile("/etc/profile.d/autologout", "TMOUT=600\n", 0o644, 0, 0).
		AddFile("/etc/profile.d/autologout.sh", "TMOUT=1\n", 0o644, 0, 0)
	if env := shellEnv(t, m); len(env.TMOUT) != 1 || env.TMOUT[0].Value != "600" {
		t.Errorf("default names: tmout %+v", env.TMOUT)
	}
}

// A loop over /etc/profile.d that is not understood leaves the facts
// incomplete: what it sources is unknown, not absent.
func TestShellEnvUnknownProfileLoop(t *testing.T) {
	t.Parallel()
	for _, profile := range []string{
		"for i in $(ls /etc/profile.d); do . /etc/profile.d/$i; done\n",
		"for i in $(run-parts --list --regex '(' /etc/profile.d); do . $i; done\n",
	} {
		m := hostfs.NewMemFS().AddFile("/etc/profile", profile, 0o644, 0, 0).AddFile("/etc/profile.d/x.sh", "umask 000\n", 0o644, 0, 0)
		f, err := collect(t, shellEnvCollector{}, m)
		if err != nil || f.Complete {
			t.Errorf("%q: complete %v, %v; want incomplete", profile, f.Complete, err)
		}
	}
}

// Only the system-wide files set TMOUT for every user; root's own files
// set it for root alone.
func TestShellEnvSystemEffective(t *testing.T) {
	t.Parallel()
	m := hostfs.NewMemFS().
		AddFile("/etc/profile", "umask 022\n", 0o644, 0, 0).
		AddFile("/root/.bashrc", "TMOUT=600\nreadonly TMOUT\nexport TMOUT\n", 0o644, 0, 0).
		AddFile("/root/.bash_profile", ". ~/.bashrc\n", 0o644, 0, 0)
	env := shellEnv(t, m)
	if env.Effective["TMOUT"].Value != "600" {
		t.Errorf("root's effective = %+v", env.Effective)
	}
	if _, ok := env.SystemEffective["TMOUT"]; ok {
		t.Errorf("system-wide effective = %+v, want none", env.SystemEffective)
	}
	m.AddFile("/etc/profile.d/autologout.sh", "TMOUT=300\n", 0o644, 0, 0).AddFile("/etc/profile", "umask 022\n"+profileLoop, 0o644, 0, 0)
	if env := shellEnv(t, m); env.SystemEffective["TMOUT"].Value != "300" || env.Effective["TMOUT"].Value != "600" {
		t.Errorf("system %+v, root %+v", env.SystemEffective, env.Effective)
	}
}

// A non-root scan that cannot look into /root does not know which login
// file bash reads: the facts are incomplete, not empty.
func TestShellEnvRootUnreadable(t *testing.T) {
	t.Parallel()
	m := hostfs.NewMemFS().
		AddFile("/etc/profile", "TMOUT=600\nexport TMOUT\n", 0o644, 0, 0).
		AddFile("/root/.profile", "unset TMOUT\n", 0o644, 0, 0).
		SetError("/root", fsErrPermission)
	f, err := collect(t, shellEnvCollector{}, m)
	if err != nil || f.Complete {
		t.Errorf("complete %v, %v; want incomplete", f.Complete, err)
	}
}

func TestShellEnvUnreadable(t *testing.T) {
	t.Parallel()
	m := hostfs.NewMemFS().AddFile("/etc/profile", "umask 022\n"+profileLoop, 0o644, 0, 0).AddDir("/etc/profile.d", 0o755, 0, 0).SetError("/etc/profile.d", fsErrPermission)
	f, err := collect(t, shellEnvCollector{}, m)
	if err != nil || f.Complete {
		t.Errorf("an unreadable profile.d must make the facts incomplete: %v, complete %v", err, f.Complete)
	}
}

func TestShellEnvBlocksAndUnset(t *testing.T) {
	t.Parallel()
	m := hostfs.NewMemFS().AddFile("/etc/profile", profileLoop, 0o644, 0, 0).AddFile("/etc/profile.d/tmout.sh",
		"[ -n \"$SSH_TTY\" ] && echo ssh # TMOUT=1 in a comment\n"+
			"if [ \"$USER\" = root ]; then TMOUT=300;fi\n"+
			"TMOUT=600\n"+
			"case $- in *i*) umask 077;; esac\n"+
			"umask 027\n"+
			"unset TMOUT\n", 0o644, 0, 0)
	env := shellEnv(t, m)
	if len(env.TMOUT) != 3 {
		t.Fatalf("tmout = %+v", env.TMOUT)
	}
	if v := env.TMOUT[0]; v.Value != "300" || !v.Conditional {
		t.Errorf("one-line if: %+v, want conditional", v)
	}
	if v := env.TMOUT[1]; v.Value != "600" || v.Conditional {
		t.Errorf("after the block: %+v, want unconditional", v)
	}
	if v := env.TMOUT[2]; !v.Unset || v.Value != "" || v.Source != "/etc/profile.d/tmout.sh:6" {
		t.Errorf("unset: %+v", v)
	}
	if len(env.Umask) != 2 || !env.Umask[0].Conditional || env.Umask[1].Conditional {
		t.Errorf("umask = %+v", env.Umask)
	}
}

func TestShellEnvEffectiveTMOUT(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name, profile string
		want          string // "" when unset
	}{
		{"none", "umask 022\n", ""},
		{"set", "TMOUT=600\nexport TMOUT\n", "600"},
		{"conditional only", "if [ \"$USER\" = root ]; then\n  TMOUT=300\nfi\n", ""},
		{"later conditional positive keeps it", "TMOUT=600\n[ -n \"$X\" ] && TMOUT=300\n", "600"},
		{"later conditional zero breaks it", "TMOUT=600\n[ -n \"$X\" ] && if true; then TMOUT=0; fi\n", ""},
		{"later conditional unset breaks it", "TMOUT=600\nif [ -n \"$X\" ]; then unset TMOUT; fi\n", ""},
		{"only after &&", "[ -n \"$SSH_TTY\" ] && TMOUT=600\n", ""},
		{"set then unset on one line", "TMOUT=600; unset TMOUT\n", ""},
		{"quoted hash is not a comment", "PS1='\\h # '; TMOUT=0\n", "0"},
		{"unset afterwards", "TMOUT=600\nunset TMOUT\n", ""},
		{"read-only survives unset", "readonly TMOUT=600\nunset TMOUT\nTMOUT=0\n", "600"},
		{"last wins", "TMOUT=600\nTMOUT=1800\n", "1800"},
		{"echoed text is not an assignment", "echo 'TMOUT=0' >> /tmp/x\nTMOUT=600\n", "600"},
		{"printed double quotes", "printf \"export TMOUT=1800\\n\" | tee /etc/profile.d/x.sh\n", ""},
		{"unquoted echo", "echo export TMOUT=0 >> /etc/profile\nTMOUT=600\n", "600"},
		{"printf with a format and an argument", "printf '%s\\n' 'export TMOUT=1800' > /etc/profile.d/t.sh\nTMOUT=600\n", "600"},
		{"escaped quotes in the printed text", "echo \"set \\\"x\\\" TMOUT=0\" >> f\nTMOUT=600\n", "600"},
		{"echo inside a block", "if true; then echo 'TMOUT=0'; fi\nTMOUT=600\n", "600"},
		{"an echo does not hide a real assignment on the line", "echo done; TMOUT=300\n", "300"},
		{"leading zero is decimal to bash", "TMOUT=0600\n", "600"},
		{"a plus sign is allowed", "TMOUT=+600\n", "600"},
		{"zero with zeros stays zero", "TMOUT=000\n", "0"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			env := shellEnv(t, hostfs.NewMemFS().AddFile("/etc/profile", tt.profile, 0o644, 0, 0))
			if got, ok := env.Effective["TMOUT"]; got.Value != tt.want || ok != (tt.want != "") {
				t.Errorf("effective = %+v (present %v), want %q", got, ok, tt.want)
			}
		})
	}
}

// The files are read in bash's order, following what they source.
func TestShellEnvReadingOrder(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name  string
		files map[string]string
		want  string
	}{
		// RHEL sources sh.local after profile.d/*.sh.
		{"sh.local", map[string]string{
			"/etc/profile":            "for i in /etc/profile.d/*.sh /etc/profile.d/sh.local ; do\n  . \"$i\"\ndone\n",
			"/etc/profile.d/tmout.sh": "TMOUT=600\n",
			"/etc/profile.d/sh.local": "unset TMOUT\n",
		}, ""},
		// Debian's /etc/profile sources bash.bashrc before profile.d.
		{"bash.bashrc first", map[string]string{
			"/etc/profile":         "if [ \"${PS1-}\" ]; then\n  if [ -f /etc/bash.bashrc ]; then\n    . /etc/bash.bashrc\n  fi\nfi\n" + profileLoop,
			"/etc/bash.bashrc":     "TMOUT=600\n",
			"/etc/profile.d/zz.sh": "unset TMOUT\n",
		}, ""},
		// bash reads only the first of .bash_profile, .bash_login, .profile.
		{"first login file", map[string]string{
			"/etc/profile":        "",
			"/root/.bash_profile": "# nothing\n",
			"/root/.profile":      "TMOUT=600\n",
		}, ""},
		// Hidden files in profile.d are not sourced.
		{"hidden profile.d file", map[string]string{
			"/etc/profile":             profileLoop,
			"/etc/profile.d/.tmout.sh": "TMOUT=600\nreadonly TMOUT\n",
		}, ""},
		{"sourced from bashrc", map[string]string{
			"/etc/profile":        "",
			"/root/.bash_profile": "if [ -f ~/.bashrc ]; then\n  . ~/.bashrc\nfi\n",
			"/root/.bashrc":       "if [ -f /etc/bashrc ]; then . /etc/bashrc; fi\n",
			"/etc/bashrc":         "TMOUT=900\n",
		}, "900"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := hostfs.NewMemFS()
			for name, content := range tt.files {
				m.AddFile(name, content, 0o644, 0, 0)
			}
			env := shellEnv(t, m)
			if got, ok := env.Effective["TMOUT"]; got.Value != tt.want || ok != (tt.want != "") {
				t.Errorf("effective = %+v (present %v), want %q; tmout %+v", got, ok, tt.want, env.TMOUT)
			}
		})
	}
}

// A conditional readonly may block a later change: the result is unknown.
func TestShellEnvUncertainReadonly(t *testing.T) {
	t.Parallel()
	m := hostfs.NewMemFS().
		AddFile("/etc/profile", "TMOUT=600\nif [ \"$(id -u)\" -ne 0 ]; then readonly TMOUT; fi\n", 0o644, 0, 0).
		AddFile("/root/.profile", "TMOUT=0\n", 0o644, 0, 0)
	f, err := collect(t, shellEnvCollector{}, m)
	if err != nil || len(f.Unknown) != 1 || f.Unknown[0] != "effective" {
		t.Errorf("unknown %v, err %v", f.Unknown, err)
	}
}

// A loop the scanner cannot follow completely leaves the facts incomplete:
// it must not drop part of what the line sources.
func TestShellEnvLoopLineNotFullyUnderstood(t *testing.T) {
	t.Parallel()
	for name, profile := range map[string]string{
		"list continues after run-parts": "for i in $(run-parts --list /etc/profile.d) /etc/profile.d/x.sh; do . $i; done\n",
		"dynamic item in a literal list": "for i in /etc/profile.d/*.sh $(ls /etc/profile.d/extra); do . $i; done\n",
		"variable item in a list":        "for i in /etc/profile.d/*.sh $EXTRA; do . $i; done\n",
		"loop behind &&":                 "[ -d /etc/profile.d ] && for i in /etc/profile.d/*.sh; do . $i; done\n",
		"loop after then":                "if [ -d /etc/profile.d ]; then for i in /etc/profile.d/*.sh; do . $i; done; fi\n",
		"regex with \\d":                 "for i in $(run-parts --list --regex '^\\d+\\.sh$' /etc/profile.d); do . $i; done\n",
		"regex with a flag group":        "for i in $(run-parts --list --regex '(?i)\\.SH$' /etc/profile.d); do . $i; done\n",
		"regex with backslash in class":  "for i in $(run-parts --list --regex '^[\\w]+\\.sh$' /etc/profile.d); do . $i; done\n",
		"brace expansion in a list":      "for i in /etc/profile.d/{a,b}.sh; do . $i; done\n",
		"GNU word boundary":              "for i in $(run-parts --list --regex '\\<x' /etc/profile.d); do . $i; done\n",
		"backslash after a first ]":      "for i in $(run-parts --list --regex '[]\\w]+' /etc/profile.d); do . $i; done\n",
		"class POSIX does not have":      "for i in $(run-parts --list --regex '[[:word:]]+' /etc/profile.d); do . $i; done\n",
		"double quoted regex expands":    "for i in $(run-parts --list --regex \"^$NAME\\.sh$\" /etc/profile.d); do . $i; done\n",
	} {
		m := hostfs.NewMemFS().AddFile("/etc/profile", profile, 0o644, 0, 0).AddFile("/etc/profile.d/x.sh", "umask 000\n", 0o644, 0, 0)
		f, err := collect(t, shellEnvCollector{}, m)
		if err != nil || f.Complete {
			t.Errorf("%s: complete %v, %v; want incomplete", name, f.Complete, err)
		}
	}
}

// What follows a loop's list on its line is still read.
func TestShellEnvAfterLoopOnSameLine(t *testing.T) {
	t.Parallel()
	for _, profile := range []string{
		"for i in $(run-parts --list /etc/profile.d); do . $i; done; . /etc/extra.sh\n",
		"for i in /etc/profile.d/*.sh; do . $i; done; . /etc/extra.sh\n",
	} {
		m := hostfs.NewMemFS().AddFile("/etc/profile", profile, 0o644, 0, 0).AddFile("/etc/extra.sh", "TMOUT=450\n", 0o644, 0, 0)
		if env := shellEnv(t, m); len(env.TMOUT) != 1 || env.TMOUT[0].Value != "450" {
			t.Errorf("%q: tmout %+v, want the 450 of /etc/extra.sh", profile, env.TMOUT)
		}
	}
}

// An empty --regex matches every name; it is not the same as no --regex.
func TestShellEnvRunPartsEmptyRegex(t *testing.T) {
	t.Parallel()
	m := hostfs.NewMemFS().
		AddFile("/etc/profile", "for i in $(run-parts --list --regex '' /etc/profile.d); do . $i; done\n", 0o644, 0, 0).
		AddFile("/etc/profile.d/a.conf", "TMOUT=700\n", 0o644, 0, 0)
	if env := shellEnv(t, m); len(env.TMOUT) != 1 || env.TMOUT[0].Value != "700" {
		t.Errorf("tmout %+v, want the 700 of a.conf", env.TMOUT)
	}
}

// A directory with more files than vmsctl reads is reported once, quickly.
func TestShellEnvRunPartsManyFiles(t *testing.T) {
	t.Parallel()
	m := hostfs.NewMemFS().AddFile("/etc/profile", "for i in $(run-parts --list /etc/profile.d); do . $i; done\n", 0o644, 0, 0)
	for i := range 3 * maxShellFiles {
		m.AddFile(fmt.Sprintf("/etc/profile.d/f%04d", i), "umask 022\n", 0o644, 0, 0)
	}
	f, err := collect(t, shellEnvCollector{}, m)
	if err != nil || f.Complete {
		t.Fatalf("complete %v, %v; want incomplete", f.Complete, err)
	}
	if len(f.Skipped) > 3 { // one for the directory, and the bashrc files that a shell of root reads
		t.Errorf("%d skip notes reported, want at most 3: %v", len(f.Skipped), f.Skipped)
	}
}

// The notes about a loop name the file and line, never its text, which may
// hold a secret.
func TestShellEnvLoopNotesHoldNoSourceText(t *testing.T) {
	t.Parallel()
	m := hostfs.NewMemFS().AddFile("/etc/profile",
		"for i in $(ls /etc/profile.d); do export API_TOKEN=hunter2; done\n"+
			"for i in $(run-parts --list --regex '\\d$x' /etc/profile.d); do TOKEN=hunter2 . $i; done\n", 0o644, 0, 0)
	f, err := collect(t, shellEnvCollector{}, m)
	if err != nil || f.Complete {
		t.Fatalf("complete %v, %v; want incomplete", f.Complete, err)
	}
	for _, note := range f.Skipped {
		if strings.Contains(note, "hunter2") || strings.Contains(note, "TOKEN") {
			t.Errorf("note holds source text: %q", note)
		}
		if !strings.HasPrefix(note, "/etc/profile:") {
			t.Errorf("note does not name the file and line: %q", note)
		}
	}
}

// Continued lines are read as one, as bash does: a loop list may continue on
// the next line, an unrelated for loop must not make the facts incomplete,
// and a backslash in a comment continues nothing.
func TestShellEnvContinuedLines(t *testing.T) {
	t.Parallel()
	m := hostfs.NewMemFS().
		AddFile("/etc/profile", "for i in \\\n  /etc/profile.d/*.sh; do . $i; done\n"+
			"for colors in \"$HOME/.a\" \\\n    \"$HOME/.b\"; do\n  [ -e \"$colors\" ] && break\ndone\n"+
			"# a comment that ends in a backslash \\\nTMOUT=900\n", 0o644, 0, 0).
		AddFile("/etc/profile.d/x.sh", "umask 027\n", 0o644, 0, 0)
	f, err := collect(t, shellEnvCollector{}, m)
	if err != nil || !f.Complete {
		t.Fatalf("complete %v, %v, skipped %v", f.Complete, err, f.Skipped)
	}
	env := f.Value.(*ShellEnv)
	if len(env.Umask) != 1 || env.Umask[0].Value != "027" {
		t.Errorf("umask %+v, want the 027 of x.sh from the continued loop", env.Umask)
	}
	if len(env.TMOUT) != 1 || env.TMOUT[0].Value != "900" || env.TMOUT[0].Source != "/etc/profile:8" {
		t.Errorf("tmout %+v, want 900 at /etc/profile:8", env.TMOUT)
	}
}

// Only an odd number of trailing backslashes continues a line; a list cut off
// by the end of the file, or a runaway join, leaves the facts incomplete; a
// quote that spans the join keeps a "#" inside it.
func TestShellEnvContinuationEdges(t *testing.T) {
	t.Parallel()
	m := hostfs.NewMemFS().AddFile("/etc/profile", "echo a \\\\\nTMOUT=900\nPATH=\"/usr/bin:\\\n/opt/x#y\"\n", 0o644, 0, 0)
	f, err := collect(t, shellEnvCollector{}, m)
	if err != nil || !f.Complete {
		t.Fatalf("complete %v, %v, skipped %v", f.Complete, err, f.Skipped)
	}
	env := f.Value.(*ShellEnv)
	if len(env.TMOUT) != 1 || env.TMOUT[0].Source != "/etc/profile:2" {
		t.Errorf("tmout %+v, want one at /etc/profile:2 (an even number of backslashes ends the line)", env.TMOUT)
	}
	if len(env.Path) != 1 || env.Path[0].Value != "/usr/bin:/opt/x#y" {
		t.Errorf("path %+v, want the quoted value across the join", env.Path)
	}

	for name, profile := range map[string]string{
		"list cut off by the end": "for i in /etc/profile.d/*.sh \\",
		"runaway join":            strings.Repeat(strings.Repeat("x", 63)+" \\\n", maxJoinedLine/32),
	} {
		m := hostfs.NewMemFS().AddFile("/etc/profile", profile, 0o644, 0, 0)
		if f, err := collect(t, shellEnvCollector{}, m); err != nil || f.Complete {
			t.Errorf("%s: complete %v, %v; want incomplete", name, f.Complete, err)
		}
	}
}

// A TMOUT bash does not read as a number is no timeout: its value is empty,
// which the checks report, instead of the digits it starts with.
func TestShellEnvTMOUTNotANumber(t *testing.T) {
	t.Parallel()
	for _, v := range []string{"600s", "0x10", "+", "99999999999999999999", "$((10*60))"} {
		env := shellEnv(t, hostfs.NewMemFS().AddFile("/etc/profile", "TMOUT="+v+"\n", 0o644, 0, 0))
		if len(env.TMOUT) != 1 || env.TMOUT[0].Value != "" {
			t.Errorf("TMOUT=%s: %+v, want an empty value", v, env.TMOUT)
		}
	}
}

// Printed text is not sourced either.
func TestShellEnvPrintedSourceIsNotFollowed(t *testing.T) {
	t.Parallel()
	m := hostfs.NewMemFS().
		AddFile("/etc/profile", "echo \". /etc/x.sh\"\nprintf 'source /etc/x.sh\\n'\n", 0o644, 0, 0).
		AddFile("/etc/x.sh", "TMOUT=1\n", 0o644, 0, 0)
	if env := shellEnv(t, m); len(env.TMOUT) != 0 {
		t.Errorf("tmout %+v, want none: the file is only printed", env.TMOUT)
	}
}

// A loop that lists files but never uses its variable sources nothing; a loop
// whose body uses it does, also across lines and next to nested loops.
func TestShellEnvLoopBodyDecidesWhatIsSourced(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name, profile string
		want          string // "" when TMOUT stays unset
	}{
		{"empty body", "for h in /etc/profile.d/*.sh; do : ; done\n", ""},
		{"body on later lines", "for h in /etc/profile.d/*.sh; do\n  echo $h\n  . \"$h\"\ndone\n", "600"},
		{"body without the variable", "for h in /etc/profile.d/*.sh; do\n  true\ndone\n", ""},
		{"braced variable", "for h in /etc/profile.d/*.sh; do . ${h}; done\n", "600"},
		{"nested loop before the source", "for h in /etc/profile.d/*.sh; do\n  for x in 1 2; do :; done\n  . $h\ndone\n", "600"},
		{"do without a space", "for h in /etc/profile.d/*.sh;do . \"$h\";done\n", "600"},
		{"one-line body", "for h in /etc/profile.d/*.sh; do . $h; done\n", "600"},
		{"done inside a word does not end the body", "for h in /etc/profile.d/*.sh; do\n  touch x.done\n  . $h\ndone\n", "600"},
		{"another variable with the same prefix", "for h in /etc/profile.d/*.sh; do\n  echo $hdr\ndone\n", ""},
		{"run-parts loop with an empty body", "for h in $(run-parts --list /etc/profile.d); do : ; done\n", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := hostfs.NewMemFS().AddFile("/etc/profile", tt.profile, 0o644, 0, 0).AddFile("/etc/profile.d/t.sh", "TMOUT=600\n", 0o644, 0, 0)
			env := shellEnv(t, m)
			if got, ok := env.Effective["TMOUT"]; got.Value != tt.want || ok != (tt.want != "") {
				t.Errorf("effective %+v (present %v), want %q", got, ok, tt.want)
			}
		})
	}
}

// The files a profile.d loop sources run under the conditions around the loop: the
// stock guards hold in a login shell, any other makes what they set conditional.
// The run-parts loop of Debian's /etc/profile is read under the same rules.
func TestShellEnvRunPartsLoopGuards(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		profile     string
		conditional bool
	}{
		"unguarded":    {"for i in $(run-parts --list --regex '\\.sh$' /etc/profile.d); do . \"$i\"; done\n", false},
		"a condition":  {"if [ \"$X\" ]; then\n  for i in $(run-parts --list --regex '\\.sh$' /etc/profile.d); do . \"$i\"; done\nfi\n", true},
		"a body guard": {"for i in $(run-parts --list --regex '\\.sh$' /etc/profile.d); do [ \"$X\" ] && . \"$i\"; done\n", true},
	} {
		t.Run(name, func(t *testing.T) {
			m := hostfs.NewMemFS().AddFile("/etc/profile", tt.profile, 0o644, 0, 0).AddFile("/etc/profile.d/t.sh", "TMOUT=600\n", 0o644, 0, 0)
			env := shellEnv(t, m)
			if len(env.TMOUT) != 1 || env.TMOUT[0].Conditional != tt.conditional {
				t.Errorf("TMOUT %+v, want one value, conditional %v", env.TMOUT, tt.conditional)
			}
		})
	}
}

func TestShellEnvProfileLoopGuards(t *testing.T) {
	t.Parallel()
	loop := "  for i in /etc/profile.d/*.sh; do\n    if [ -r \"$i\" ]; then\n      . \"$i\"\n    fi\n  done\n"
	tests := []struct {
		name, profile string
		conditional   bool
	}{
		{"no guard (the RHEL form)", "for i in /etc/profile.d/*.sh; do\n  if [ -r \"$i\" ]; then\n    . \"$i\"\n  fi\ndone\n", false},
		{"the Debian guard", "if [ -d /etc/profile.d ]; then\n" + loop + "  unset i\nfi\n", false},
		{"two stock guards", "if [ -d /etc/profile.d ]; then\n  if [ \"$PS1\" ]; then\n" + loop + "  fi\nfi\n", false},
		{"another condition", "if [ \"$ENABLE_PROFILE_D\" = yes ]; then\n" + loop + "fi\n", true},
		{"a stock guard inside another condition", "if [ \"$X\" ]; then\n  if [ -d /etc/profile.d ]; then\n" + loop + "  fi\nfi\n", true},
		{"a loop that is itself inside a loop", "for k in 1 2; do\n" + loop + "done\n", true},
		{"the else branch of a stock guard", "if [ -d /etc/profile.d ]; then\n  :\nelse\n" + loop + "fi\n", true},
		{"an elif branch", "if [ -d /etc/profile.d ]; then\n  :\nelif [ \"$X\" ]; then\n" + loop + "fi\n", true},
		{"the stock guard after a closed block", "if [ \"$X\" ]; then :; fi\nif [ -d /etc/profile.d ]; then\n" + loop + "fi\n", false},
		{"a one-line block does not hide the outer guard", "if [ \"$X\" ]; then\n  if [ -d /etc/profile.d ]; then :; fi\n" + loop + "fi\n", true},
		{"a condition around the source in the body", "for i in /etc/profile.d/*.sh; do\n  if [ \"$X\" ]; then\n    . \"$i\"\n  fi\ndone\n", true},
		{"an and-list in the body", "for i in /etc/profile.d/*.sh; do\n  [ \"$X\" ] && . \"$i\"\ndone\n", true},
		{"the RHEL body with its interactive branches", "for i in /etc/profile.d/*.sh; do\n  if [ -r \"$i\" ]; then\n    if [ \"${-#*i}\" != \"$-\" ]; then\n      . \"$i\"\n    else\n      . \"$i\" >/dev/null\n    fi\n  fi\ndone\n", false},
		{"the readable-file guard around the loop is not a stock guard", "if [ -r \"$i\" ]; then\n" + loop + "fi\n", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := hostfs.NewMemFS().AddFile("/etc/profile", tt.profile, 0o644, 0, 0).AddFile("/etc/profile.d/t.sh", "TMOUT=600\n", 0o644, 0, 0)
			env := shellEnv(t, m)
			if len(env.TMOUT) != 1 || env.TMOUT[0].Value != "600" || env.TMOUT[0].Conditional != tt.conditional {
				t.Errorf("TMOUT %+v, want one value 600, conditional %v", env.TMOUT, tt.conditional)
			}
		})
	}
}

// Review findings: constructs that are not what they look like.
func TestShellEnvReviewedEdgeCases(t *testing.T) {
	t.Parallel()
	scan := func(profile string) *ShellEnv {
		return shellEnv(t, hostfs.NewMemFS().AddFile("/etc/profile", profile, 0o644, 0, 0))
	}
	// A function whose brace is on the next line is one block, not two.
	if env := scan("foo()\n{\n  :\n}\nTMOUT=900\n"); len(env.TMOUT) != 1 || env.TMOUT[0].Conditional {
		t.Errorf("after a function: %+v", env.TMOUT)
	}
	// An unquoted PATH value ends at ; & | and ).
	if env := scan("PATH=/usr/bin:/bin;export PATH\n"); len(env.Path) != 1 || env.Path[0].Value != "/usr/bin:/bin" {
		t.Errorf("path = %+v", env.Path)
	}
	// The body of a here-document is text; a shell reading it runs it.
	if env := scan("cat <<EOF\nTMOUT=0\numask 000\nEOF\nTMOUT=600\n"); len(env.TMOUT) != 1 || len(env.Umask) != 0 || env.Effective["TMOUT"].Value != "600" {
		t.Errorf("heredoc: tmout %+v umask %+v", env.TMOUT, env.Umask)
	}
	if env := scan("cat > /tmp/x <<'END'\nTMOUT=0\nEND\nsh <<EOF\numask 000\nEOF\n. /dev/stdin <<EOF\numask 022\nEOF\n"); len(env.TMOUT) != 0 || len(env.Umask) != 1 || env.Umask[0].Value != "022" {
		t.Errorf("heredoc: tmout %+v umask %+v", env.TMOUT, env.Umask)
	}
	// umask: printing options are no value; short numbers and expansions are listed.
	for in, want := range map[string]string{"umask -p\n": "", "umask -S\n": "", "umask\n": "", "umask 22\n": "22", "umask $UMASK\n": "$UMASK", "umask \"077\"\n": "077", "umask -S 002\n": "002", "umask u=rwx,g=rx,o=\n": "u=rwx,g=rx,o="} {
		env := scan(in)
		got := ""
		if len(env.Umask) > 0 {
			got = env.Umask[0].Value
		}
		if got != want {
			t.Errorf("%q: umask %q, want %q", in, got, want)
		}
	}
	// A conditional timeout longer than the unconditional one means some shells wait longer.
	if env := scan("TMOUT=900\nif [ \"$X\" ]; then TMOUT=86400; fi\n"); len(env.Effective) != 0 {
		t.Errorf("effective = %+v, want none", env.Effective)
	}
	// An escaped quote inside double quotes does not end the string.
	if env := scan("echo \"a \\\" # b\"; TMOUT=300\n"); env.Effective["TMOUT"].Value != "300" {
		t.Errorf("effective = %+v", env.Effective)
	}
}
