package collect

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/with-developer/vmsctl/internal/engine"
	"github.com/with-developer/vmsctl/internal/hostfs"
)

// The files of an image are judged as they are in it, so what its command makes of them when a container starts is not known.
func TestFilePermsOfImageCommand(t *testing.T) {
	t.Parallel()
	e := builtinEngine(t)
	sh := func(script string) []string { return []string{"/bin/sh", "-c", script} }
	for name, tc := range map[string]struct {
		command []string
		known   bool // /etc/passwd passes as without the command
	}{
		"none":                     {nil, true},
		"chmod":                    {sh("chmod 666 /etc/passwd && exec app"), false},
		"without a shell":          {[]string{"chmod", "666", "/etc/passwd"}, false},
		"with letters":             {sh("chmod -v a+w,o-x /etc/passwd"), false},
		"chown":                    {sh("chown nobody /etc/passwd; exec app"), false},
		"chgrp":                    {sh("if true; then /bin/chgrp 5 /etc/group /etc/passwd; fi"), false},
		"a pattern":                {sh("chmod 777 /etc/pass*"), false},
		"its folder":               {sh("chown -R app:app /etc/"), false},
		"all":                      {sh("chmod --recursive 777 /"), false},
		"from the folder":          {sh("cd /etc && chmod 666 passwd"), false},
		"in a variable":            {sh("F=/etc/passwd; chmod 666 \"$F\""), false},
		"a mode of outside":        {sh("chmod $MODE /etc/passwd"), false},
		"behind an entrypoint":     {[]string{"tini", "--", "bash", "-ec", "busybox chmod 666 '/etc/passwd'"}, false},
		"a mode of a branch":       {sh("MODE=600; [ -n \"$X\" ] && MODE=666; chmod $MODE /etc/passwd"), false},
		"an owner of a branch":     {sh("O=root; [ -n \"$X\" ] && O=app; chown $O /etc/passwd"), false},
		"a file of a branch":       {sh("F=/x; [ -n \"$X\" ] && F=/etc/passwd; chmod 666 \"$F\""), false},
		"in a loop":                {sh("for f in /etc/passwd /etc/group; do chmod 666 $f; done"), false},
		"in a loop, all":           {sh("for d in /; do chown -R app $d; done"), false},
		"in a loop, not all known": {sh("for d in \"$X\" /; do chown -R app $d; done"), false},
		"in a loop, a part":        {sh("for f in group passwd; do chmod 666 /etc/$f; done"), false},
		"in a loop, a part, -R":    {sh("for d in etc var; do chown -R app \"/$d\"; done"), false},
		"in a loop, read":          {sh("echo /etc/passwd | while read f; do chmod 666 $f; done"), false},
		"in a loop, a folder":      {sh("for d in /data /etc; do chown -R app \"$d\"; done"), false},
		"in a function":            {sh("f() { chmod 666 \"$1\"; }; f /etc/passwd"), false},
		"in a function, 2":         {sh("f() { chmod 666 $1; }; f /etc/passwd"), false},
		"in an array":              {[]string{"bash", "-c", "A=(/etc/passwd /x); for f in \"${A[@]}\"; do chmod 666 $f; done"}, false},
		"braces":                   {[]string{"/bin/bash", "-c", "chmod 666 /etc/{passwd,group}"}, false},
		"too deep":                 {sh(strings.Repeat("eval ", 40) + "chmod 666 /etc/passwd"), false},
		"it takes all away":        {sh("chmod go= /etc/passwd"), true},
		"another one in a loop":    {sh("for f in /data /srv; do chown -R app $f; done; exec app"), true},
		"another one, relative":    {sh("cd /srv; chmod 600 a b; chmod 0600 x /etc/passwd; exec app"), false}, // x can be a mode
		"a loop, then cd /":        {sh("for d in /data /config; do mkdir -p $d; chown -R app:app $d; done; cd / && exec app"), true},
		"a loop, and another use":  {sh("grep app /etc/passwd; for d in data srv; do chown -R app /$d; done; cd /; exec app"), true},
		"a web server":             {sh("chown -R www-data /var/www && cd / && exec apache2 -DFOREGROUND"), true},
		"a database":               {sh("chown -R postgres \"$PGDATA\"; cd /; exec gosu postgres postgres -D \"$PGDATA\""), true},
		"an entrypoint":            {sh("chmod +x /entrypoint.sh && cd / && exec /entrypoint.sh"), true},
		"nothing is known":         {sh("echo app:x:9:9::/:/bin/sh >> /etc/passwd; chown \"$UID\" \"$HOME\"; exec app"), true},
		"the mode that it has":     {sh("chmod 0644 /etc/passwd && exec app"), true},
		"a stricter one":           {sh("chmod 600 /etc/passwd; chmod go-w,o-x /etc/passwd"), true},
		"the owner that it has":    {sh("chown -R root:root /etc; chgrp 0 /etc/passwd; chown root /etc/passwd"), true},
		"another file":             {sh("chmod +x /entry.sh; chown -R app:app /data /var/log/app; chmod 1777 /tmp; exec app"), true},
		"a folder without -R":      {sh("chown app /etc && chmod 777 /etc"), true},
		"a file of outside":        {sh("chown -R \"$PUID:$PGID\" \"$DATA\" && exec app"), true},
		"another one in a folder":  {sh("cd /srv && chmod 666 passwd; cd \"$X\"; chmod 666 passwd"), true},
		"only said":                {sh("echo 'chmod 666 /etc/passwd'; exec app"), true},
		"another command names it": {sh("chmod +x /x; echo app:x:9:9::/:/bin/sh >> /etc/passwd"), true},
	} {
		t.Run(name, func(t *testing.T) {
			m := hostfs.NewMemFS().AddFile("/etc/passwd", "root:x:0:0::/root:/bin/sh\n", 0o644, 0, 0).AddFile("/etc/group", "root:x:0:\n", 0o644, 0, 0).
				AddFile("/etc/shadow", "", 0o666, 0, 0)
			osRelease(m, "debian 12")
			h := hostfs.NewTestHost(m, nil, false)
			h.Command = tc.command
			got := scanChecks(t, e, h)
			want := engine.StatusError
			if tc.known {
				want = engine.StatusPass
			}
			if c := got["files.passwd-perms"]; c.Status != want {
				t.Errorf("files.passwd-perms = %s, want %s (%s)", c.Status, want, c.Reason)
			}
			if c := got["files.shadow-perms"]; c.Status != engine.StatusFail { // whatever the command does
				t.Errorf("files.shadow-perms = %s (%s)", c.Status, c.Reason)
			}
		})
	}
}

// Names are those of the image: a chown to the owner and the group that a file has changes nothing.
func TestOwnersOfImageCommand(t *testing.T) {
	t.Parallel()
	for script, want := range map[string]bool{
		"chown root:shadow /etc/shadow":    false,
		"chown 0:42 /etc/shadow":           false,
		"chgrp shadow /etc/shadow":         false,
		"chown :shadow /etc/shadow":        false,
		"chown shadow:shadow /etc/shadow":  true,
		"chown root:app /etc/shadow":       true,
		"chown root: /etc/shadow":          true, // the group of root
		"chown root:nosuch /etc/shadow":    true,
		"chown \"$O\" /etc/shadow":         true,
		"chown root:shadow -R /etc/shadow": false,
	} {
		m := hostfs.NewMemFS().AddFile("/etc/passwd", "root:x:0:0::/root:/bin/sh\napp:x:9:9::/:/bin/sh\n", 0o644, 0, 0).
			AddFile("/etc/group", "root:x:0:\nshadow:x:42:\napp:x:9:\n", 0o644, 0, 0).AddFile("/etc/shadow", "", 0o640, 0, 42)
		h := hostfs.NewTestHost(m, nil, false)
		h.Command = []string{"/bin/sh", "-c", script}
		fi, err := m.Stat("/etc/shadow")
		if err != nil {
			t.Fatal(err)
		}
		if got := (filesystemCollector{}).FilesChangedBy(t.Context(), h)(fi); got != want {
			t.Errorf("%q: %v", script, got)
		}
	}
}

// A short command cannot make a long list: each word that is not known stands for every value of the loops, or every path.
func TestModeChangesAreBounded(t *testing.T) {
	t.Parallel()
	const n = 4000
	for name, script := range map[string]string{
		"one word, many times":  "for f in x; do :; done; chmod 666" + strings.Repeat(" $f", n) + "; app" + strings.Repeat(" /a/b", n),
		"a loop of many":        "for f in" + strings.Repeat(" /a/b", n) + "; do chmod 666" + strings.Repeat(" $f/x $f", n) + "; done",
		"a word of many":        "for f in " + strings.Repeat("a", n) + "; do chmod 666 " + strings.Repeat("$f", n) + "; done",
		"read, and many paths":  "read f; chmod 666" + strings.Repeat(" $f", n) + "; app" + strings.Repeat(" /a/b", n),
		"many words of a file":  "chmod 666" + strings.Repeat(" /a/b", n),
		"many functions, no to": strings.Repeat("chmod $1;", n) + "app" + strings.Repeat(" /a/b", n),
	} {
		changes, unread := changesOfCommand(t.Context(), hostfs.NewMemFS(), []string{"sh", "-c", script})
		size := 0
		for _, c := range changes {
			size += len(c.file)
		}
		if size > maxImageCommandWork || len(changes) > 2*maxModeChanges || len(changes) > maxModeChanges && !unread {
			t.Errorf("%s: %d changes, unread %v", name, len(changes), unread)
		}
	}
}

// The configuration of the SSH server, with the image of issue #770. No built-in profile has files.sshd-config-perms.
func TestSSHDConfigChangedByImageCommand(t *testing.T) {
	t.Parallel()
	for script, want := range map[string]bool{
		"chmod 666 /etc/ssh/sshd_config && /usr/sbin/sshd -D": true,
		"chown app /etc/ssh/ssh*; /usr/sbin/sshd -D":          true,
		"chmod 600 /etc/ssh/ssh_host_*; /usr/sbin/sshd -D":    false,
	} {
		h := commandHost("/bin/sh", "-c", script)
		fi, err := h.FS.Stat(sshdConfig)
		if err != nil {
			t.Fatal(err)
		}
		if got := (filesystemCollector{}).FilesChangedBy(t.Context(), h)(fi); got != want {
			t.Errorf("%q: %v", script, got)
		}
	}
}

// The command of an image is untrusted: a long one takes no long time and makes nothing pass, and no text of it comes out.
func TestFilePermsOfLongImageCommand(t *testing.T) {
	// Not parallel: it measures time.
	for name, command := range map[string][]string{
		"many files": {"sh", "-c", "chmod 666" + strings.Repeat(" /x/*/hunter2", 1<<16) + " /etc/passwd"},
		"many tools": {"sh", "-c", strings.Repeat("chmod 666 /hunter2;", 1<<15)},
		"it grows":   {"sh", "-c", "A='chmod 666 /hunter2;';" + strings.Repeat("A=\"$A $A\";", 100) + "eval \"$A\""},
		"many words": slices.Repeat([]string{"chmod 666 /etc/passwd;"}, 1<<17),
	} {
		m := hostfs.NewMemFS().AddFile("/etc/passwd", "root:x:0:0::/root:/bin/sh\n", 0o644, 0, 0).AddFile("/etc/group", "root:x:0:\n", 0o644, 0, 0)
		osRelease(m, "debian 12")
		h := hostfs.NewTestHost(m, nil, false)
		h.Command = command
		start := time.Now()
		c := scanChecks(t, builtinEngine(t), h)["files.passwd-perms"]
		if took := time.Since(start); took > 20*time.Second {
			t.Errorf("%s: %s", name, took)
		}
		if c.Status != engine.StatusError || strings.Contains(c.Reason, "hunter2") {
			t.Errorf("%s: %s (%s)", name, c.Status, c.Reason)
		}
	}
}
