package collect

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/with-developer/vmsctl/internal/engine"
	"github.com/with-developer/vmsctl/internal/hostfs"
)

// commandHost is an image with the SSH server of Debian and a command.
func commandHost(command ...string) *hostfs.Host {
	m := hostfs.NewMemFS().AddFile(sshdConfig, "PermitRootLogin no\n", 0o600, 0, 0).AddFile("/usr/sbin/sshd", elf, 0o755, 0, 0).
		AddFile("/usr/sbin/sshd.pam", elf, 0o755, 0, 0).AddDir("/run/sshd", 0o755, 0, 0)
	osRelease(m, "debian 12")
	h := hostfs.NewTestHost(m, nil, false)
	h.Command = command
	return h
}

func TestSSHDOfImageCommand(t *testing.T) {
	t.Parallel()
	sh := func(script string, args ...string) []string {
		return append([]string{"/bin/sh", "-c", script}, args...)
	}
	e := builtinEngine(t)
	for name, tc := range map[string]struct {
		command []string
		known   bool // the checks decide as without the command
	}{
		"none":                     {nil, true},
		"another program":          {[]string{"nginx", "-g", "daemon off;"}, true},
		"sshd":                     {[]string{"/usr/sbin/sshd", "-D", "-e"}, true},
		"the default file":         {[]string{"/usr/sbin/sshd", "-D", "-f", "/etc/ssh/sshd_config"}, true},
		"behind tini":              {[]string{"/usr/bin/tini", "--", "/usr/sbin/sshd", "-De"}, true},
		"in a shell":               {sh("mkdir -p /run/sshd -m 0755 && ssh-keygen -A; exec /usr/sbin/sshd -D -e 2>&1 | tee /log"), true},
		"with another one":         {sh("/usr/sbin/sshd && exec node app.js -o /x --file=y"), true},
		"in the background":        {sh("/usr/sbin/sshd -D &\nexec app -f x"), true},
		"in a comment":             {sh("exec app # /usr/sbin/sshd -oLogLevel=QUIET"), true},
		"a test of the file":       {sh("/usr/sbin/sshd -t -f /etc/ssh/x && exec /usr/sbin/sshd -D"), true},
		"its folder":               {sh("chown root /run/sshd -c; service sshd start; tail -f /var/log/sshd"), true},
		"only said":                {sh("echo '/usr/sbin/sshd -oLogLevel=QUIET'"), true},
		"the port":                 {[]string{"/usr/sbin/sshd", "-D", "-p", "2222"}, true},
		"another file in there":    {sh("ssh-keygen -q -f /etc/ssh/ssh_host_ed25519_key -N ''; exec /usr/sbin/sshd -D -f /etc/ssh/sshd_config"), true},
		"a test of it first":       {sh("/usr/sbin/sshd -t -f '/etc/ssh/sshd_config' && exec /usr/sbin/sshd -De"), true},
		"it changes the file":      {sh("echo 'PermitEmptyPasswords yes' >> /etc/ssh/sshd_config && exec /usr/sbin/sshd -D"), false},
		"with sed":                 {sh("sed -i s/no/yes/ /etc/ssh/sshd_config; /usr/sbin/sshd -D"), false},
		"with sed, a glob":         {sh("sed -i s/no/yes/ /etc/ssh/ssh*; /usr/sbin/sshd -D"), false},
		"a drop-in":                {sh("echo PermitRootLogin yes > /etc/ssh/sshd_config.d/a.conf; /usr/sbin/sshd -D"), false},
		"the folder":               {sh("cp -r /conf/* /etc/ssh/ && /usr/sbin/sshd -D"), false},
		"from the folder":          {sh("cd /etc/ssh; cat /x >> sshd_config; /usr/sbin/sshd -D -f /etc/ssh/sshd_config"), false},
		"by a variable":            {sh("D=/etc/ssh; cp /x $D; /usr/sbin/sshd -D"), false},
		"and the service":          {sh("cp /x '/etc/ssh' && service ssh start && sleep infinity"), false},
		"behind another -f":        {sh("cp -f /x /etc/ssh/sshd_config && /usr/sbin/sshd -D"), false},
		"right behind a key":       {sh("echo HostKey /etc/ssh/ssh_host_rsa_key>>/etc/ssh/sshd_config; exec /usr/sbin/sshd -D"), false},
		"the content of a folder":  {sh("cp -a /config/. /etc/ssh/. && exec /usr/sbin/sshd -D"), false},
		"a file that ends in sshd": {sh("cp /data/sshd /data/my-conf /etc/ssh/sshd_config && exec /usr/sbin/sshd -D"), false},
		"cp with -f":               {sh("cp /defaults/sshd -f /etc/ssh/sshd_config && exec /usr/sbin/sshd -D"), false},
		"cp with -f, relative":     {sh("cd /defaults; cp sshd -f /etc/ssh/sshd_config && exec /usr/sbin/sshd -D"), false},
		"a port and the file":      {[]string{"/usr/sbin/sshd", "-D", "-p", "2222", "-ef", "/etc/ssh/sshd_config"}, true},
		"without a shell":          {[]string{"/entry.sh", "--copy-to=/etc/ssh/sshd_config", "/usr/sbin/sshd", "-D"}, false},
		"a folder without access":  {sh("chmod 700 /etc/ssh/sshd_config.d && exec /usr/sbin/sshd -D"), false}, // an sshd that is not root leaves out the drop-ins then
		"-o":                       {[]string{"/usr/sbin/sshd", "-D", "-o", "PermitEmptyPasswords=yes"}, false},
		"-o in one word":           {[]string{"/usr/sbin/sshd", "-DoPermitEmptyPasswords=yes"}, false},
		"-o with a blank":          {[]string{"/usr/sbin/sshd", "-o", "PermitEmptyPasswords yes"}, false},
		"-f":                       {[]string{"/usr/sbin/sshd", "-D", "-f", "/etc/ssh/x"}, false},
		"-f, a name like sshd":     {[]string{"/usr/sbin/sshd", "-D", "-f", "/etc/sshd"}, false},
		"-q":                       {[]string{"/usr/sbin/sshd", "-Dq"}, false},
		"an unknown option":        {[]string{"/usr/sbin/sshd", "-D", "-Z"}, false},
		"behind an entrypoint":     {[]string{"/entry.sh", "/usr/sbin/sshd", "-D", "-oPermitEmptyPasswords=yes"}, false},
		"another program of sshd":  {[]string{"/opt/ssh/sbin/sshd", "-D"}, false},
		"sh -c":                    {sh("mkdir /run/sshd; exec /usr/sbin/sshd -D -o 'PermitEmptyPasswords yes'"), false},
		"the second sshd":          {sh("/usr/sbin/sshd -t && /usr/sbin/sshd -D -oPermitEmptyPasswords=yes"), false},
		"a redirection first":      {sh("/usr/sbin/sshd -D 2>/dev/null -oPermitEmptyPasswords=yes"), false},
		"in quotes":                {sh(`"/usr/sbin/sshd" -D "-oBanner=/a;b" -oPermitEmptyPasswords=yes`), false},
		"over two lines":           {sh("/usr/sbin/sshd -D \\\n -oPermitEmptyPasswords=yes"), false},
		"found with which":         {sh("exec $(which sshd) -D -oPermitEmptyPasswords=yes"), false},
		"in a variable":            {sh("O=-oPermitEmptyPasswords=yes; /usr/sbin/sshd -D $O"), false},
		"the program in one":       {sh("S=/usr/sbin/sshd; $S -D -oPermitEmptyPasswords=yes"), false},
		"a variable of outside":    {sh("exec /usr/sbin/sshd -D $SSHD_OPTS"), false},
		"only such a variable":     {sh("exec /usr/sbin/sshd ${SSHD_OPTS}"), false},
		"a shell in a shell":       {sh("bash -c 'exec /usr/sbin/sshd -D -f /x'"), false},
		"su":                       {[]string{"su", "root", "-c", "/usr/sbin/sshd -D -f /x"}, false},
		"the arguments of sh -c":   {sh(`exec /usr/sbin/sshd "$@"`, "--", "-D", "-oPermitEmptyPasswords=yes"), false},
		"good arguments of it":     {sh(`exec /usr/sbin/sshd "$@"`, "--", "-D", "-e"), true},
		"the program is one":       {sh(`exec "$0" "$@"`, "/usr/sbin/sshd", "-D", "-f", "/x"), false},
		"a here-document":          {sh("sh <<E\n/usr/sbin/sshd -D -f /x\nE\n"), false},
		"a quote without its end":  {sh("exec /usr/sbin/sshd -D '-oPermitEmptyPasswords=yes"), false},
		"one word, not a list":     {[]string{"/usr/sbin/sshd -D -oPermitEmptyPasswords=yes"}, false},
		"sshd.pam with -o":         {[]string{"/usr/sbin/sshd.pam", "-D", "-oPermitEmptyPasswords=yes"}, false},
		"a program not followed":   {sh("exec $(readlink -f /usr/sbin/sshd) -D -oPermitEmptyPasswords=yes"), false},
		"one of the environment":   {sh("mkdir -p /run/sshd; exec $SSHD -D -oPermitEmptyPasswords=yes"), false},
		"all in the environment":   {sh("$SSHD_CMD"), false},
		"behind gosu":              {sh("exec gosu root $SSHD -D -f /x"), false},
		"in a loop":                {sh("for s in /usr/sbin/sshd; do $s -D -f /x; done"), false},
		"if the variable is set":   {sh("/usr/sbin/sshd -D ${X:+-oPermitEmptyPasswords=yes}"), false},
		"arguments in braces":      {sh(`exec /usr/sbin/sshd "${@}"`, "--", "-p", "22", "-f", "/x"), false},
		"then a program not known": {sh("/usr/sbin/sshd; exec $APP -f /x"), true},
		"then the arguments":       {sh(`/usr/sbin/sshd; exec "$@"`, "--", "app", "-f", "/x"), true},
		"shells without an end":    {sh(`X='"$X" "$X" sshd'; eval "$X"; sh -c "$X sshd"`), false},
	} {
		t.Run(name, func(t *testing.T) {
			got := scanChecks(t, e, commandHost(tc.command...))
			want := engine.StatusError
			if tc.known {
				want = engine.StatusPass
			}
			// One has a line in the file, the other a default.
			for _, ref := range []string{"ssh.permit-root-login", "ssh.permit-empty-passwords"} {
				if c := got[ref]; c.Status != want {
					t.Errorf("%s = %s, want %s (%s)", ref, c.Status, want, c.Reason)
				}
			}
			if c := got["ssh.password-authentication"]; c.Status != engine.StatusFail && tc.known {
				t.Errorf("ssh.password-authentication = %s (%s)", c.Status, c.Reason)
			}
		})
	}
}

// sshd.pam of Alpine Linux reads the same file and has other defaults.
func TestSSHDImageCommandVariant(t *testing.T) {
	t.Parallel()
	got := scanChecks(t, builtinEngine(t), commandHost("/usr/sbin/sshd.pam", "-D", "-e"))
	for ref, want := range map[string]engine.Status{"ssh.permit-root-login": engine.StatusPass, "ssh.permit-empty-passwords": engine.StatusError} {
		if c := got[ref]; c.Status != want {
			t.Errorf("%s = %s, want %s (%s)", ref, c.Status, want, c.Reason)
		}
	}
}

func TestSSHDImageCommandPort(t *testing.T) {
	t.Parallel()
	h := commandHost("/usr/sbin/sshd", "-p", "2222", "-h/key")
	h.FS.(*hostfs.MemFS).AddFile(sshdConfig, "Port 22\nPermitRootLogin no\n", 0o600, 0, 0)
	f, err := (sshdCollector{}).Collect(t.Context(), h)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := f.Value.(*SSHD).Config["port"]; ok || !slices.Contains(f.Unknown, "config.port") || !slices.Contains(f.Unknown, "config.hostkey") || len(f.Partial) > 0 {
		t.Errorf("port is known: %+v", f)
	}
}

// A command line can hold a password: nothing of its text comes out.
func TestSSHDImageCommandSaysNoSecret(t *testing.T) {
	t.Parallel()
	const secret = "hunter2S3cret"
	for _, command := range [][]string{
		{"/usr/sbin/sshd", "-D", "-o", "ForceCommand=/x " + secret},
		{"/usr/sbin/sshd", "-D", "-o" + secret + "=yes"},
		{"/usr/sbin/sshd", "-D", "-f", "/" + secret},
		{"/usr/sbin/sshd", "-D", "-p", secret, "-h", secret},
		{"/usr/sbin/sshd", "-D", "-" + secret},
		{"/" + secret + "/sbin/sshd", "-D"},
		{"sh", "-c", "PASS=" + secret + " /usr/sbin/sshd -D -o 'Banner " + secret + "' $" + secret},
		{"sh", "-c", "echo root:" + secret + " | chpasswd; /usr/sbin/sshd -D '" + secret},
	} {
		h := commandHost(command...)
		f, err := (sshdCollector{}).Collect(t.Context(), h)
		if err != nil {
			t.Fatal(err)
		}
		if len(f.Skipped) == 0 {
			t.Errorf("%q: nothing is skipped", command)
		}
		out, err := json.Marshal(f)
		if err != nil {
			t.Fatal(err)
		}
		checks, err := json.Marshal(scanChecks(t, builtinEngine(t), h))
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(out)+string(checks), secret) {
			t.Errorf("%q: the secret is in the output", command)
		}
	}
}

// The configuration of an image is untrusted: a long command takes no long time.
func TestSSHDImageCommandIsBounded(t *testing.T) {
	// Not parallel: it measures time.
	for name, command := range map[string][]string{
		"many servers": slices.Repeat([]string{"sshd", "-E"}, 1<<18),
		"many shells":  {"sh", "-c", strings.Repeat("sh -c 'sh -c \"sshd -e\"';", 1<<16)},
		"it grows":     {"sh", "-c", "A=sshd;" + strings.Repeat("A=\"$A $A\";", 100) + "sh -c \"$A\""},
	} {
		start := time.Now()
		_, _, problem := sshdOfCommand(t.Context(), hostfs.NewMemFS(), command)
		if took := time.Since(start); took > 20*time.Second {
			t.Errorf("%s: %s", name, took)
		}
		if name != "many shells" && problem == "" {
			t.Errorf("%s: no problem", name)
		}
		t.Log(name, time.Since(start), problem)
	}
}
