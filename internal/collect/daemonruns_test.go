package collect

import (
	"fmt"
	"io/fs"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/with-developer/vmsctl/internal/engine"
	"github.com/with-developer/vmsctl/internal/hostfs"
)

// ranDaemon is a server of a test: a check that passes for the usual configuration, or does not apply when nothing starts the server.
type ranDaemon struct {
	name, check  string
	config, text string
	option       string // that names another configuration
}

var ranDaemons = []ranDaemon{
	{"sshd", "ssh.permit-root-login", sshdConfig, "PermitRootLogin no\n", "-f /srv/open.conf"},
	{"snmpd", "services.snmp-access-restricted", "/etc/snmp/snmpd.conf", "agentaddress udp:161\nrouser alice\n", "-C -c /srv/open.conf"},
	{"vsftpd", "services.vsftpd-no-anonymous", "/etc/vsftpd.conf", "anonymous_enable=NO\n", "/srv/open.conf"},
	{"named", "services.bind-restrict-transfer", "/etc/named.conf", "options { allow-transfer { none; }; };\nzone \"a.example\" { type master; file \"a\"; };\n", "-c /srv/open.conf"},
	{"smbd", "services.samba-no-guest", sambaConfig, closedSamba, "-D -s /srv/open.conf"},
}

// scriptHost is a host with the usual configuration of all servers that starts an init script called "files" without systemd.
func scriptHost(d ranDaemon, script string) *hostfs.MemFS {
	m := hostfs.NewMemFS().AddSymlink("/sbin/init", "/lib/sysvinit/init").AddSymlink("/etc/rc2.d/S01files", "../init.d/files").
		AddFile("/opt/x/sbin/"+d.name, "\x7fELF of "+d.name, 0o755, 0, 0).AddFile("/usr/bin/tool", "\x7fELF", 0o755, 0, 0)
	for _, other := range ranDaemons {
		m.AddFile(other.config, other.text, 0o600, 0, 0)
	}
	return m.AddFile("/etc/init.d/files", "#!/bin/sh\n"+strings.NewReplacer("NAME", d.name, "HALF", strings.TrimSuffix(d.name, "d"), "OPTION", d.option).Replace(script), 0o755, 0, 0)
}

// scriptForms start NAME with the option OPTION. We ran each with the smbd of Debian 12.
var scriptForms = map[string]string{
	"the path in a variable":                  "DAEMON=/opt/x/sbin/NAME\n$DAEMON OPTION\n",
	"a prefix in a variable":                  "P=/opt/x\nDAEMON=$P/sbin/NAME\n$DAEMON OPTION\n",
	"options in a variable":                   "P=/opt/x\nOPTS='OPTION'\n${P}/sbin/NAME $OPTS\n",
	"by its name":                             "PATH=/opt/x/sbin:$PATH\nprog=NAME\n$prog OPTION\n",
	"by its name only":                        "PATH=/opt/x/sbin\nNAME OPTION\n",
	"a prefix that is not known":              "$PREFIX/sbin/NAME OPTION\n",
	"start-stop-daemon":                       "D=/opt/x/sbin\nstart-stop-daemon --start --quiet --exec $D/NAME -- OPTION\n",
	"start-stop-daemon, in short":             "D=/opt/x/sbin\nstart-stop-daemon -S -q -x $D/NAME -- OPTION\n",
	"start-stop-daemon, as":                   "D=/opt/x/sbin\nstart-stop-daemon --start --startas=$D/NAME -- OPTION\n",
	"daemon of Red Hat":                       ". /etc/init.d/functions\nprog=NAME\ndaemon --pidfile=/run/x.pid $prog OPTION\n",
	"start_daemon of the LSB":                 "D=/opt/x\nstart_daemon -p /run/x.pid $D/sbin/NAME OPTION\n",
	"a file with the variable":                ". /etc/default/files\n$BIN OPTION\n",
	"a file with half of it":                  ". /etc/default/files\n$DIR/$WHICH OPTION\n",
	"a loop":                                  "for d in tool NAME; do /opt/x/sbin/$d OPTION; done\n",
	"a loop over a variable":                  "ALL='tool NAME'\nfor d in $ALL; do\n  /opt/x/sbin/$d OPTION\ndone\n",
	"a function":                              "launch() {\n  \"/opt/x/sbin/$1\" OPTION\n}\nlaunch NAME\n",
	"a function in a loop":                    "launch() { $DIR/$1 OPTION; }\nfor d in tool NAME; do launch $d; done\n",
	"a choice":                                "D=$P/sbin/NAME\n[ -x \"$D\" ] || D=/usr/bin/tool\n$D OPTION\n",
	"another script":                          "P=/opt/x\n$P/start.sh\n",
	"start-stop-daemon and a script":          "P=/opt/x\nstart-stop-daemon --start --exec $P/start.sh\n",
	"start-stop-daemon and a shell":           "P=/opt/x/sbin\nstart-stop-daemon --start --exec /bin/sh -- -c \"exec $P/NAME OPTION\"\n",
	"readlink":                                "P=/opt/x/sbin\n$(readlink -f $P/NAME) OPTION\n",
	"su":                                      "P=/opt/x/sbin\nsu root -c \"$P/NAME OPTION\"\n",
	"su --command=":                           "P=/opt/x/sbin\nsu - root --command=\"$P/NAME OPTION\"\n",
	"su -lc":                                  "P=/opt/x/sbin\nsu -lc \"$P/NAME OPTION\" root\n",
	"a link under another name":               "P=/opt/x\n$P/sbin/other OPTION\n",
	"init-d-script of Debian":                 "P=/opt/x\nDAEMON=$P/sbin/NAME\n. /lib/init/init-d-script\n",
	"behind a quote without an end":           "echo it's here\nP=/opt/x\n$P/sbin/NAME OPTION\n",
	"a function before its variables":         "start() { $P/sbin/$prog OPTION; }\nP=/opt/x\nprog=NAME\nstart\n",
	"a function that sets it":                 "setup() { DAEMON=$P/sbin/$prog; }\nP=/opt/x\nprog=NAME\nsetup\n$DAEMON OPTION\n",
	"a function called twice":                 "launch() { $D/$1 $OPTS; }\nD=/opt/x/sbin\nOPTS=--version\ncase $1 in version) launch tool ;; esac\nD=/usr/bin\nlaunch NAME >/dev/null\nD=/opt/x/sbin\nOPTS='OPTION'\nlaunch NAME\n",
	"half of the name in a function":          "launch() { $D/${1}d OPTION; }\nD=/opt/x/sbin\nN=NAME\nlaunch ${N%d}\nlaunch HALF\n",
	"a function of another file":              ". /opt/x/lib.sh\nlaunch NAME\n",
	"a wrapper of start-stop-daemon":          "D=/opt/x/sbin\nstart-stop-daemon --start --exec $D/NAME --startas /usr/bin/tool -- OPTION\n",
	"a default that is set":                   "P=/opt/x\n: ${DAEMON:=$P/sbin/NAME}\n$DAEMON OPTION\n",
	"a default":                               ". /etc/default/none\n${DAEMON:-/opt/x/sbin/NAME} OPTION\n",
	"an array":                                "DAEMONS=(nmbd NAME)\nfor d in \"${DAEMONS[@]}\"; do\n  $SBIN/$d OPTION\ndone\n",
	"an array over lines":                     "local -a X=(\n  tool # (the first)\n  'NAME'\n)\nfor d in ${X[*]}; do $SBIN/$d OPTION; done\n",
	"an array that grows":                     "X=(tool)\nX+=(\"NAME\")\nfor d in \"${X[@]}\"; do $SBIN/$d OPTION; done\n",
	"an array of paths":                       "P=/opt/x\nX=(/usr/bin/tool \"$P/sbin/NAME\")\n\"${X[1]}\" OPTION\n",
	"an array with a command":                 "P=/opt/x\nCMD=(\"$P/sbin/NAME\" OPTION)\n\"${CMD[@]}\"\n",
	"an array that grows by options":          "P=/opt/x\nX=($P/sbin/NAME)\nX+=(OPTION)\n$X OPTION\n",
	"an array for another program":            "P=/opt/x/sbin\nX=(--start --exec $P/NAME -- OPTION)\nstart-stop-daemon \"${X[@]}\"\n",
	"an array for a tool":                     "P=/opt/x/sbin\nX=($P/NAME OPTION)\n/usr/bin/tool \"${X[@]}\"\n",
	"an array of one branch":                  "P=/opt/x/sbin\nX=($P/NAME)\nif [ -n \"$Y\" ]; then X=(/usr/bin/tool); fi\n\"${X[@]}\" OPTION\n",
	"a command in an array":                   "P=/opt/x/sbin\nX=($($P/NAME OPTION))\n",
	"two elements in a line":                  "X[0]=tool X[1]=NAME\nfor d in \"${X[@]}\"; do $SBIN/$d OPTION; done\n",
	"an element with options":                 "X[0]=\"NAME OPTION\"\n$SBIN/${X[0]}\n",
	"other init scripts":                      "for s in NAME cron; do /etc/init.d/$s start; done\n",
	"supervise-daemon":                        "supervise-daemon files --start --exec /usr/bin/env -- /opt/x/start.sh\n",
	"options that are not known":              "start-stop-daemon --start --pid /run/x.pid --exec /usr/bin/env -- /opt/x/start.sh\n",
	"an option without its value":             "start() { start-stop-daemon --start --pidfile $PID --exec /opt/x/start.sh; }\nPID=/run/x.pid\nstart\n",
	"a script of start-stop-daemon":           "start-stop-daemon --start --exec /bin/sh /opt/x/start.sh\n",
	"an element of an array":                  "X[0]=tool\nX[1]=NAME\nfor d in \"${X[@]}\"; do $SBIN/$d OPTION; done\n",
	"behind a shift of numbers":               "((mask = 1 << 3))\nP=/opt/x\n$P/sbin/NAME OPTION\n",
	"options like those of start-stop-daemon": "P=/opt/x\nstart-stop-daemon --start --exec $P/sbin/NAME -- OPTION -K --stop\n",
	"stop before start":                       "/etc/init.d/svc stop\n/etc/init.d/svc start\n",
	"restart above start":                     "case $1 in\nrestart) $0 stop; $0 start ;;\nstart) /opt/x/start.sh ;;\nesac\n",
	"an action of a branch":                   "if [ \"$1\" = start ]; then A=start; else A=stop; fi\nfor s in cron NAME; do /etc/init.d/$s $A; done\n",
	"an action of a case":                     "case $1 in start) A=start ;; stop) A=stop ;; esac\nfor s in cron NAME; do /etc/init.d/$s $A; done\n",
	"an action behind a test":                 "A=start\n[ \"$1\" = stop ] && A=stop\n/etc/init.d/svc $A\n",
	"an action of a test only":                "A=$1\n[ -z \"$A\" ] && A=stop\n/etc/init.d/svc $A\n",
	"an action with a default":                "A=$1\n/etc/init.d/svc ${A:-stop}\n",
	"an action of a function":                 "A=start\nstop() { A=stop; }\n/etc/init.d/svc $A\n",
	"an action of set":                        "set -- start\n[ -f /x ] && set -- stop\n/etc/init.d/svc $1\n",
	"an action in a command":                  "C='/etc/init.d/svc start'\n[ \"$1\" = stop ] && C='/etc/init.d/svc stop'\n$C\n",
	"an action in an array":                   "C=(/etc/init.d/svc start)\n[ \"$1\" = stop ] && C=(/etc/init.d/svc stop)\n\"${C[@]}\"\n",
	"no action":                               "for s in cron NAME; do /etc/init.d/$s; done\n",
	"an option of a branch":                   "D=/opt/x/sbin\nif [ \"$1\" = start ]; then OP=--start; else OP=--stop; fi\nstart-stop-daemon $OP --exec $D/NAME -- OPTION\n",
	"an option of a function":                 "D=/opt/x/sbin\nOP=-S\nstop() { OP=-K; }\nstart-stop-daemon \"$OP\" -x $D/NAME -- OPTION\n",
	"options of a branch":                     "D=/opt/x/sbin\nOP=\"--start --exec $D/NAME\"\n[ \"$1\" = stop ] && OP='--stop --pidfile /run/x.pid'\nstart-stop-daemon $OP\n",
	"arguments of a branch":                   "D=/opt/x/sbin\nargs=(-V)\n[ \"$1\" = start ] && args=(OPTION)\n$D/NAME \"${args[@]}\"\n",
	"arguments that a branch adds":            "D=/opt/x/sbin\nargs=(OPTION)\n[ \"$1\" = test ] && args+=(-t -T -v -V)\n$D/NAME \"${args[@]}\"\n",
	"arguments of an element":                 "D=/opt/x/sbin\nargs[0]=-V\nargs[0]=-D\n$D/NAME \"${args[@]}\"\n",
	"arguments of a function":                 "D=/opt/x/sbin\nargs=(OPTION)\nshow() { args=(-t -v -V); }\n$D/NAME \"${args[@]}\"\n",
	"another program in a branch":             "D=/opt/x/sbin\nCMD=(/usr/bin/tool -D)\nif [ \"$1\" = start ]; then CMD=(NAME OPTION); fi\nnohup \"${CMD[@]}\"\n",
	"another program of a function":           "PATH=/opt/x/sbin\nCMD=(NAME OPTION)\ntest() { CMD=(tool); }\n\"${CMD[@]}\"\n",
	"an element that is set twice":            "PATH=/opt/x/sbin\nX[0]=tool\nX[0]=NAME\n\"${X[@]}\"\n",
	"options of a function":                   "D=/opt/x/sbin\nOPTS=\"OPTION\"\ntest() { OPTS='-t -v -V'; }\n$D/NAME $OPTS\n",
	"an array for bash -c":                    "D=/opt/x/sbin\nCMD=(nohup $D/NAME OPTION)\nbash -c \"${CMD[*]}\"\n",
	"an array for su -c":                      "D=/opt/x/sbin\nCMD=($D/NAME OPTION)\nsu root -c \"${CMD[*]}\"\n",
	"the keys of an array":                    "declare -A M=([tool]=\"-D\" [NAME]=\"-D\")\nfor d in \"${!M[@]}\"; do /opt/x/sbin/$d ${M[$d]}; done\n",
	"the key of an element":                   "declare -A M\nM[tool]=-D\nM[\"NAME\"]=-D\nfor d in \"${!M[@]}\"; do $SBIN/$d ${M[$d]}; done\n",
	"a shift in brackets":                     "P=/opt/x\nm=$(( (1 + (2)) << 3 ))\n$P/sbin/NAME OPTION\n",
	"a shift behind brackets":                 "P=/opt/x\n(( m = (1 + (2)) << 3 ))\n$P/sbin/NAME OPTION\n",
	"a shift over lines":                      "P=/opt/x\n((\n  m = 1 << 3\n))\n$P/sbin/NAME OPTION\n",
	"an old shift":                            "P=/opt/x\nm=$[1<<3]\n$P/sbin/NAME OPTION\n",
	"a shell in two shells":                   "P=/opt/x\n((echo '(') ; ($P/sbin/NAME OPTION))\n",
	"elements for another program":            "D=/opt/x/sbin\nA[0]=--bind\nA[1]=$D/NAME\nA[2]=-D\n/usr/bin/tool \"${A[@]}\"\n",
	"a branch adds to the array of a program": "D=/opt/x/sbin\nA=(--bind)\n[ -f /x ] && A+=($D/NAME OPTION)\n/usr/bin/tool \"${A[@]}\"\n",
	"an array behind an assignment":           "PATH=/opt/x/sbin\nCMD=(tool -D)\n[ \"$1\" = start ] && CMD=(NAME OPTION)\nLANG=C \"${CMD[@]}\"\n",
	"an array for a function":                 "PATH=/opt/x/sbin\nCMD=(tool -D)\n[ \"$1\" = start ] && CMD=(NAME OPTION)\nrun() { \"$@\"; }\nrun \"${CMD[@]}\"\n",
	"an array for ip":                         "PATH=/opt/x/sbin\nCMD=(tool -D)\n[ \"$1\" = start ] && CMD=(NAME OPTION)\nip netns exec b \"${CMD[@]}\"\n",
	"options of set":                          "D=/opt/x/sbin\nset -- OPTION\n[ \"$1\" = test ] && set -- -t -T -v -V\n$D/NAME \"$@\"\n",
	"an option of set":                        "D=/opt/x/sbin\nset -- --start\n[ -f /x ] && set -- --stop\nstart-stop-daemon $1 --exec $D/NAME -- OPTION\n",
	"a test in a command":                     "D=/opt/x/sbin\nCMD=\"$D/NAME OPTION\"\n[ \"$1\" = test ] && CMD=\"$D/NAME -t -T -v -V\"\n$CMD\n",
	"a stop in a command":                     "D=/opt/x/sbin\nC=\"start-stop-daemon --start --exec $D/NAME -- OPTION\"\nstop() { C=\"start-stop-daemon --stop --exec $D/NAME\"; }\n$C\n",
	"a function called rotate":                "rotate() { $1/NAME OPTION; }\nA=rotate\nD=/opt/x/sbin\nif true; then $A $D; fi\n",
	"a quoted action":                         "A=start\nt() { A=stop; }\nsu root -c \"/etc/init.d/svc '$A'\"\n",
	"an array in a variable":                  "CMD=(/opt/x/sbin/NAME OPTION)\nL=\"${CMD[@]}\"\n$L\n",
	"a here-document of a shell":              "P=/opt/x\nsh <<EOF\n$P/sbin/NAME OPTION\nEOF\n",
	"a here-document of a loop":               "while read d; do\n  /opt/x/sbin/$d OPTION\ndone <<EOF\nNAME\nEOF\n",
}

func withFiles(m *hostfs.MemFS, d ranDaemon) *hostfs.MemFS {
	return m.AddFile("/etc/default/files", "BIN=/opt/x/sbin/"+d.name+"\nDIR=/opt/x/sbin\nWHICH="+d.name+"\n", 0o644, 0, 0).
		AddFile("/opt/x/start.sh", "#!/bin/sh\nD=/opt/x/sbin\nexec $D/"+d.name+" "+d.option+"\n", 0o755, 0, 0).
		AddSymlink("/opt/x/sbin/other", d.name).
		AddFile("/opt/x/lib.sh", "launch() {\n  /opt/x/sbin/$1 "+d.option+"\n}\n", 0o644, 0, 0).
		AddFile("/etc/init.d/svc", "#!/bin/sh\ncase $1 in\nstart) /opt/x/start.sh ;;\nesac\n", 0o755, 0, 0).
		AddFile("/lib/init/init-d-script", "do_start() { start-stop-daemon --start --exec $DAEMON -- $DAEMON_ARGS; }\n", 0o755, 0, 0)
}

// An init script with another name that starts a server through a variable: which configuration it reads is not known.
func TestServersOfAScriptOfAnotherName(t *testing.T) {
	t.Parallel()
	e := builtinEngine(t)
	for _, d := range ranDaemons {
		for name, script := range scriptForms {
			c := scanChecks(t, e, hostfs.NewTestHost(withFiles(scriptHost(d, script), d), nil, false))[d.check]
			if c.Status != engine.StatusError {
				t.Errorf("%s, %s: %s (%s)", d.name, name, c.Status, c.Reason)
			}
		}
	}
}

// The same in what a unit, OpenRC or init runs.
func TestServersOfAScriptOfAUnit(t *testing.T) {
	t.Parallel()
	e := builtinEngine(t)
	const command = "P=/opt/x\n$P/sbin/NAME OPTION\n"
	for _, d := range ranDaemons {
		script := strings.NewReplacer("NAME", d.name, "OPTION", d.option).Replace(command)
		for name, change := range map[string]func(*hostfs.MemFS){
			"a unit": func(m *hostfs.MemFS) { enable(m, "files.service", "[Service]\nExecStart=/opt/x/start.sh\n") },
			"a unit with a shell": func(m *hostfs.MemFS) {
				enable(m, "files.service", "[Service]\nEnvironment=P=/opt/x\nExecStart=/bin/sh -c 'exec $P/sbin/"+d.name+" "+d.option+"'\n")
			},
			"a unit with su": func(m *hostfs.MemFS) {
				enable(m, "files.service", "[Service]\nExecStart=/bin/su - root --command=\"/opt/x/sbin/"+d.name+" "+d.option+"\"\n")
			},
			"a unit's ExecStartPre=": func(m *hostfs.MemFS) {
				enable(m, "files.service", "[Service]\nExecStartPre=/opt/x/start.sh\nExecStart=/usr/bin/tool\n")
			},
			"OpenRC": func(m *hostfs.MemFS) {
				m.AddSymlink("/sbin/init", "/bin/busybox").AddSymlink("/etc/runlevels/default/files", "/etc/init.d/files").
					AddFile("/etc/init.d/files", "#!/sbin/openrc-run\nstart() {\n"+script+"}\n", 0o755, 0, 0)
			},
			"command of OpenRC": func(m *hostfs.MemFS) {
				m.AddSymlink("/sbin/init", "/bin/busybox").AddSymlink("/etc/runlevels/default/files", "/etc/init.d/files").
					AddFile("/etc/conf.d/files", "P=/opt/x\n", 0o644, 0, 0).
					AddFile("/etc/init.d/files", "#!/sbin/openrc-run\ncommand=\"$P/start.sh\"\n", 0o755, 0, 0)
			},
			"command_args of OpenRC": func(m *hostfs.MemFS) {
				m.AddSymlink("/sbin/init", "/bin/busybox").AddSymlink("/etc/runlevels/default/files", "/etc/init.d/files").
					AddFile("/etc/init.d/files", "#!/sbin/openrc-run\nP=/opt/x\ncommand=/bin/sh\ncommand_args=\"-c '$P/sbin/"+d.name+" "+d.option+"'\"\n", 0o755, 0, 0)
			},
			"inittab": func(m *hostfs.MemFS) {
				m.AddFile("/etc/inittab", "x:2345:once:/opt/x/start.sh\n", 0o644, 0, 0)
			},
		} {
			m := withFiles(scriptHost(d, ""), d)
			if strings.HasPrefix(name, "a unit") {
				m = withFiles(scriptHost(d, ""), d).AddSymlink("/sbin/init", "/lib/systemd/systemd")
			}
			change(m)
			c := scanChecks(t, e, hostfs.NewTestHost(m, nil, false))[d.check]
			if c.Status != engine.StatusError {
				t.Errorf("%s, %s: %s (%s)", d.name, name, c.Status, c.Reason)
			}
		}
	}
}

// Scripts that name a server and do not start it, or that run a program that is not known and cannot be the server.
func TestScriptsThatStartNoServer(t *testing.T) {
	t.Parallel()
	e := builtinEngine(t)
	for _, d := range ranDaemons {
		stock := scanChecks(t, e, hostfs.NewTestHost(withFiles(scriptHost(d, ""), d), nil, false))
		for name, script := range map[string]string{
			"a program that is not known":          ". /etc/default/none\n$DAEMON $OPTIONS\n",
			"a message":                            "echo \"no file named NAME\"\n$DAEMON $OPTIONS\n",
			"a message in a variable":              "M=\"There are processes NAME, which run.\"\n$DAEMON $OPTIONS\n",
			"a comment":                            "# Required-Start: $NAME\n# starts NAME\n$DAEMON\n",
			"it stops the server":                  "P=/opt/x\nstart-stop-daemon --stop --exec $P/sbin/NAME\nkillproc NAME\npidof NAME\n$DAEMON\n",
			"the server's own script":              "service NAME reload\ninvoke-rc.d NAME restart\n$DAEMON\n",
			"a function that reloads the server":   "reload() {\n  service $1 reload\n}\n$DAEMON\nreload NAME\n",
			"a similar name":                       "for d in NAMEx xNAME NAME.pid; do $DIR/$d; done\n",
			"half a name":                          "ALL='NAME tool'\nX=NAME\n/usr/bin/foo-$X\n",
			"files of the server":                  "D=/var/run/$X\ntool --chdir $D/NAME --pid /run/NAME /etc/default/NAME\n$DAEMON\n",
			"a call of a service in a broken text": "service NAME start\n\"$DAEMON\n",
			"a user":                               "tool --user NAME\nchown NAME /srv\nsu NAME -c /usr/bin/tool\nstart-stop-daemon --start --chuid NAME --exec $DAEMON\ndaemon --user=NAME $PROG\n",
			"another init script":                  "for s in cron NAME; do /etc/init.d/$s reload; done\n",
			"another init script to stop":          "for s in NAME snmpd; do /etc/rc.d/init.d/$s stop; done\n",
			"another init script in a function":    "svc() { /etc/init.d/$1 $2; }\nsvc NAME stop\nsvc cron start\n",
			"it stops the server by its place":     "P=/opt/x/sbin\nstart-stop-daemon --user root --stop --exec $P/NAME -- --start\n",
			"an array of processes":                "PROCS=(crond NAME)\nfor p in \"${PROCS[@]}\"; do pgrep $p; done\n",
			"it stops the server, in short":        "P=/opt/x/sbin\nstart-stop-daemon -oK -p /run/x.pid -x $P/NAME\nstart-stop-daemon -T -x $P/NAME\n",
			"it stops the server, and a file":      "P=/opt/x/sbin\nstop() { start-stop-daemon --pidfile $PID --stop --exec $P/NAME; }\nPID=/run/x.pid\n",
			"a tool of another place":              ". /etc/default/none\nP=/opt/x/sbin\n$BIN/pidof $P/NAME\n$BIN/ldd $P/NAME\n[ -x /opt/y/bin/killproc ] || killproc $P/NAME\n",
			"it looks for the server":              "P=/opt/x/sbin\ncommand -v $P/NAME >/dev/null || exit 0\nstart-stop-daemon -Kq -x $P/NAME\n",
			"another script to stop":               "/etc/init.d/svc stop\n/etc/init.d/svc status\n",
			"a here-document":                      "cat <<EOF\nthere is no process named NAME here\nEOF\n$DAEMON\n",
			"a checksum":                           "P=/opt/x/sbin\nsha256sum $P/NAME\nldd $P/NAME\n",
			"a test through start-stop-daemon":     "P=/opt/x/sbin\nstart-stop-daemon --start --exec /usr/bin/tool -- $X\n$DAEMON\n",
		} {
			if (name == "a tool of another place" || name == "another script to stop") && d.name == "snmpd" {
				continue // scanScript counts every path of a server that a check wants off
			}
			c := scanChecks(t, e, hostfs.NewTestHost(withFiles(scriptHost(d, script), d), nil, false))[d.check]
			if want := stock[d.check]; c.Status != want.Status {
				t.Errorf("%s, %s: %s (%s), want %s", d.name, name, c.Status, c.Reason, want.Status)
			}
		}
	}
	// The usual ways to test a configuration or to print a version start nothing.
	for _, line := range []string{"sshd -t", "sshd -T", "snmpd -v", "vsftpd -v", "named -v", "named -V", "smbd -V", "smbd --build-options", "sshd -t $OPTS"} {
		name, _, _ := strings.Cut(line, " ")
		d := ranDaemons[slices.IndexFunc(ranDaemons, func(d ranDaemon) bool { return d.name == name })]
		m := scriptHost(d, "").AddSymlink("/sbin/init", "/lib/systemd/systemd").
			AddFile("/opt/x/check.sh", "#!/bin/sh\nP=/opt/x/sbin\nOPTS='-f /etc/x'\nt() { $P/"+line+"; }\nt $OPTS && timeout 5 $P/"+line+"\n", 0o755, 0, 0)
		stock := scanChecks(t, e, hostfs.NewTestHost(m, nil, false))[d.check].Status
		enable(m, "check.service", "[Service]\nExecStart=/opt/x/check.sh\n")
		if c := scanChecks(t, e, hostfs.NewTestHost(m, nil, false))[d.check]; c.Status != stock && c.Status != engine.StatusPass {
			t.Errorf("%s: %s (%s), want %s", line, c.Status, c.Reason, stock)
		}
	}
}

// What is said of a text that is not read to its end.
func TestSignsOfABrokenText(t *testing.T) {
	t.Parallel()
	for text, want := range map[string]string{
		"fail \"no directory named $APP\"\n":        "",
		"fail \"named $APP is not there\"\n":        "named",
		"su root -c \"exec named\"\n":               "named",
		"su root -c \"nohup named\"\n":              "named",
		"su root -c \"cd /; named -c /srv/x\"\n":    "named",
		"su root -c \"$NICE named\"\n":              "named",
		"su root -c \"nice -n 5 named\"\n":          "named",
		"run \"$D/named -c /srv/x\"\n":              "named",
		"SERVICES=\"postfix or named or cron\"\n":   "named",
		"su -c \"launch named\"\n":                  "named",
		"su -c \"cd /srv; launch the named now\"\n": "named",
		"daemon named\n":                            "named",
		"DATA=/srv/samba\n":                         "",
		"DATA=/srv/samba/\n":                        "",
		"DAEMON=/opt/samba/sbin/samba\n":            "smbd",
		"DAEMON=$P/samba\n":                         "smbd",
		"DAEMON=samba\n":                            "smbd",
		"DAEMON=/opt/samba-4/samba\n":               "smbd",
		"DAEMON=/srv/samba/smbd\n":                  "smbd",
	} {
		m := hostfs.NewMemFS().AddFile("/opt/samba-4/samba", "\x7fELF", 0o755, 0, 0).AddDir("/srv/samba", 0o755, 0, 0)
		s := newDaemonRuns(newUnitFiles(t.Context(), m, false))
		s.reads(text)
		s.breaks()
		got := ""
		for _, d := range ranDaemons {
			if s.mayRun(d.name) {
				got += d.name
			}
		}
		if got != want {
			t.Errorf("%q: %q, want %q", text, got, want)
		}
	}
}

// Without the right to read a script, or the file that says what it runs, no server is decided.
func TestScriptThatHidesWhatItStarts(t *testing.T) {
	t.Parallel()
	e := builtinEngine(t)
	for _, d := range ranDaemons {
		for name, file := range map[string]string{"the script": "/etc/init.d/files", "its settings": "/etc/default/files"} {
			m := withFiles(scriptHost(d, ". /etc/default/files\n$BIN\n"), d).SetError(file, fs.ErrPermission)
			if c := scanChecks(t, e, hostfs.NewTestHost(m, nil, false))[d.check]; c.Status != engine.StatusError {
				t.Errorf("%s, %s: %s (%s)", d.name, name, c.Status, c.Reason)
			}
		}
		for name, unit := range map[string]string{
			"a script of a unit":       "ExecStart=/opt/x/start.sh\n",
			"a script without a place": "WorkingDirectory=~\nExecStart=/bin/sh start.sh\n",
		} {
			m := withFiles(scriptHost(d, ""), d).AddSymlink("/sbin/init", "/lib/systemd/systemd")
			if name == "a script of a unit" {
				m.SetError("/opt/x/start.sh", fs.ErrPermission)
			}
			enable(m, "files.service", "[Service]\n"+unit)
			if c := scanChecks(t, e, hostfs.NewTestHost(m, nil, false))[d.check]; c.Status != engine.StatusError {
				t.Errorf("%s, %s: %s (%s)", d.name, name, c.Status, c.Reason)
			}
		}
		// A file that sets nothing which is run.
		m := withFiles(scriptHost(d, "BIN=/usr/bin/tool\n. /etc/default/files\n$BIN\n"), d)
		stock := scanChecks(t, e, hostfs.NewTestHost(withFiles(scriptHost(d, ""), d), nil, false))[d.check].Status
		m.SetError("/etc/default/files", fs.ErrPermission)
		if c := scanChecks(t, e, hostfs.NewTestHost(m, nil, false))[d.check]; c.Status != stock {
			t.Errorf("%s: %s (%s), want %s", d.name, c.Status, c.Reason, stock)
		}
	}
}

// No text of a script is in what is said of it.
func TestScriptsOfDaemonsHoldNoSecret(t *testing.T) {
	t.Parallel()
	const secret = "PLANTED"
	for _, d := range ranDaemons {
		for _, script := range []string{
			"P=/opt/x\nPW=" + secret + "\n$P/sbin/NAME --key " + secret + " OPTION\n",
			"for d in NAME " + secret + "; do $DIR/$d " + secret + "; done\n",
			"P=/opt/" + secret + "\n$" + secret + "/sbin/NAME " + secret + "\nsu x --command=\"" + secret + "\"\n",
		} {
			m := withFiles(scriptHost(d, script), d)
			h := hostfs.NewTestHost(m, nil, false)
			for _, c := range All() {
				if f, err := c.Collect(t.Context(), h); strings.Contains(fmt.Sprintf("%v %v", f.Skipped, err), secret) {
					t.Errorf("%s of %s: %v %v", c.Name(), d.name, f.Skipped, err)
				}
			}
		}
	}
}

// A program of another place than the usual one has another configuration, also in the script with the server's name.
func TestInitScriptOfAnotherProgram(t *testing.T) {
	t.Parallel()
	d := ranDaemons[0]
	for script, want := range map[string]engine.Status{
		"SSHD=/usr/sbin/sshd\n$SSHD $OPTIONS\n":                                         engine.StatusPass,
		"SSHD=/opt/x/sbin/sshd\n$SSHD $OPTIONS\n":                                       engine.StatusError,
		"SSHD=/usr/sbin/sshd\n$SSHD $OPTIONS\nP=/opt/x\n$P/sbin/sshd $OPTIONS\n":        engine.StatusError,
		"SSHD=/usr/sbin/sshd\n$SSHD $OPTIONS\n[ -x /opt/x/sbin/sshd ] && exit 1\n":      engine.StatusPass,
		"SSHD=/usr/sbin/sshd\nOPTIONS=\"-f /srv/open.conf\"\n$SSHD $OPTIONS\n":          engine.StatusError,
		"OPTS=\"-f /srv/open.conf\"\nSSHD=/usr/sbin/sshd\n$SSHD $OPTIONS $OPTS\n":       engine.StatusError,
		"SSHD=/opt/x/sbin/sshd\n[ -x $SSHD ] || SSHD=/usr/sbin/sshd\n$SSHD $OPTIONS\n":  engine.StatusError,
		"SSHD=/usr/sbin/sshd\n$SSHD $OPTIONS\nfor i in sshd; do /opt/x/sbin/$i; done\n": engine.StatusError,
		"SSHD=/usr/sbin/sshd\n$SSHD -t && $SSHD $OPTIONS && echo started && exit\n":     engine.StatusPass,
	} {
		m := scriptHost(d, "").AddFile("/usr/sbin/sshd", "\x7fELF", 0o755, 0, 0).
			AddSymlink("/etc/rc2.d/S02sshd", "../init.d/sshd").AddFile("/etc/init.d/sshd", "#!/bin/sh\n"+script, 0o755, 0, 0)
		if c := scanChecks(t, builtinEngine(t), hostfs.NewTestHost(m, nil, false))[d.check]; c.Status != want {
			t.Errorf("%q: %s (%s), want %s", script, c.Status, c.Reason, want)
		}
	}
	// Another name with the script's own variable.
	m := scriptHost(d, "/usr/sbin/sshd $SSHD_OPTS\n").AddFile("/usr/sbin/sshd", "\x7fELF", 0o755, 0, 0)
	if c := scanChecks(t, builtinEngine(t), hostfs.NewTestHost(m, nil, false))[d.check]; c.Status != engine.StatusError {
		t.Errorf("another name: %s (%s)", c.Status, c.Reason)
	}
}

func TestSuCommands(t *testing.T) {
	t.Parallel()
	for line, want := range map[string]string{
		"- user -c X":                      "X",
		"user -cX":                         "X",
		"-lc X user":                       "X",
		"-lcX user":                        "X",
		"-s /bin/sh -c X user":             "X",
		"-s -c X user":                     "",
		"-g c user":                        "",
		"--command X user":                 "X",
		"--command=X user":                 "X",
		"--comm=X user":                    "X",
		"--session-command=X user":         "X",
		"--session-command X user":         "X",
		"--shell=/bin/sh --command=X u":    "X",
		"-c X --command=Y user":            "X,Y",
		"- user":                           "",
		"-":                                "",
		"--":                               "",
		"user -c":                          "",
		"--supp-group=c --shell command u": "",
	} {
		commands, _ := suCommands(strings.Fields(line))
		if got := strings.Join(commands, ","); got != want {
			t.Errorf("su %s: %q, want %q", line, got, want)
		}
	}
}

// What is followed for the daemons hides no other server that a check wants off.
func TestServersBesideDaemons(t *testing.T) {
	t.Parallel()
	const telnetd = "/usr/sbin/in.telnetd"
	for name, script := range map[string]string{
		"read before by a function":   "run() { \"$@\"; }\nrun /opt/t.sh named\ncase $1 in start) /opt/t.sh named ;; esac\n",
		"a program called diff":       "/opt/diff\n",
		"a program called startproc":  "/opt/startproc\n",
		"an array in a unit":          "X=(\n  -x\n  " + telnetd + "\n)\n${X[1]} -debug\n",
		"a function called status":    "status() { /opt/t.sh $1; }\nstatus named\n",
		"words after the user of su":  "/bin/su root '-cexec \"$0\" \"$@\"' " + telnetd + " -debug\n",
		"su with --command and words": "su --shell /bin/sh - root --command 'exec \"$0\"' " + telnetd + "\n",
		"a script of su":              "su - root /opt/t.sh\n",
		"options after -- of su":      "su root -- -c /opt/t.sh\n",
	} {
		for _, unit := range []bool{false, true} {
			m := scriptHost(ranDaemons[0], script).AddFile(telnetd, "\x7fELF", 0o755, 0, 0)
			for _, file := range []string{"/opt/t.sh", "/opt/diff", "/opt/startproc"} {
				m.AddFile(file, "#!/bin/sh\nP="+telnetd+"\nexec $P -debug 23\n", 0o755, 0, 0)
			}
			if unit {
				m.AddSymlink("/sbin/init", "/lib/systemd/systemd")
				enable(m, "files.service", "[Service]\nExecStart=/bin/sh /etc/init.d/files\n")
			}
			services, _, err := readServices(t.Context(), hostfs.NewTestHost(m, nil, false))
			if err != nil {
				t.Fatal(err)
			}
			if !slices.ContainsFunc(services.Started, func(s StartedService) bool { return s.Program == telnetd }) {
				t.Errorf("%s, unit %v: %+v", name, unit, services.Started)
			}
		}
	}
}

// The options of a server come after --, and can be like those that make start-stop-daemon stop one.
func TestServerWithOptionsOfStartStopDaemon(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct{ check, program, line string }{
		{"services.no-telnet", "/usr/sbin/telnetd", "start-stop-daemon --start --exec /usr/sbin/telnetd -- -K -l /bin/login"},
		{"services.no-tftp-talk", "/usr/sbin/in.tftpd", "start-stop-daemon --start --quiet --oknodo --exec /usr/sbin/in.tftpd -- --listen --user tftp -T 500000 /srv/tftp"},
		{"services.no-tftp-talk", "/usr/sbin/in.tftpd", "start-stop-daemon --start --exec /usr/sbin/in.tftpd -- --stop"},
		{"services.no-nfs-server", "/usr/sbin/rpc.nfsd", "start-stop-daemon --start --oknodo --quiet --exec /usr/sbin/rpc.nfsd -- -T 8"},
		{"services.no-nfs-server", "/usr/sbin/rpc.nfsd", "start-stop-daemon --start --exec /usr/sbin/rpc.nfsd --chuid $NOBODY -- -T 8"},
		{"services.no-telnet", "/usr/sbin/telnetd", "start-stop-daemon -S -c -K -x /usr/sbin/telnetd"},
		{"services.no-telnet", "/usr/sbin/telnetd", "start-stop-daemon -S --chdir -T --user --stop --exec /usr/sbin/telnetd"},
	} {
		for _, kind := range []string{"sysv", "openrc", "unit"} {
			m := hostfs.NewMemFS().AddFile(tt.program, "\x7fELF", 0o755, 0, 0)
			switch kind {
			case "sysv":
				m.AddSymlink("/sbin/init", "/lib/sysvinit/init").AddSymlink("/etc/rc2.d/S01files", "../init.d/files").
					AddFile("/etc/init.d/files", "#!/bin/sh\ncase $1 in\nstart)\n  "+tt.line+"\n  ;;\nesac\n", 0o755, 0, 0)
			case "openrc":
				m.AddSymlink("/sbin/init", "/bin/busybox").AddSymlink("/etc/runlevels/default/files", "/etc/init.d/files").
					AddFile("/etc/init.d/files", "#!/sbin/openrc-run\nstart() {\n\t"+tt.line+"\n}\n", 0o755, 0, 0)
			case "unit":
				m.AddSymlink("/sbin/init", "/lib/systemd/systemd").AddFile("/opt/x/start.sh", "#!/bin/sh\n"+tt.line+"\n", 0o755, 0, 0)
				enable(m, "files.service", "[Service]\nType=forking\nExecStart=/opt/x/start.sh\n")
			}
			if c := scanChecks(t, builtinEngine(t), hostfs.NewTestHost(m, nil, false))[tt.check]; c.Status != engine.StatusFail {
				t.Errorf("%s, %s: %s (%s)", kind, tt.line, c.Status, c.Reason)
			}
		}
	}
}

// A unit's script that has other services reloaded or stopped starts none of the servers.
func TestUnitThatCallsInitScripts(t *testing.T) {
	t.Parallel()
	e := builtinEngine(t)
	for _, d := range ranDaemons {
		for _, script := range []string{
			"for s in vsftpd snmpd sshd named smbd; do /etc/init.d/$s stop; done\n", "svc() { /etc/init.d/$1 $2; }\nsvc NAME reload\n",
			"/etc/init.d/NAME status || /etc/init.d/NAME reload\n",
			"D=/etc/rc.d/init.d\nX='cron NAME'\nfor s in $X; do [ -x $D/$s ] && $D/$s try-restart; done\n",
		} {
			if d.name == "snmpd" && strings.Contains(script, "/NAME") {
				continue // each program called snmpd counts for services.no-snmp
			}
			m := withFiles(scriptHost(d, ""), d).AddSymlink("/sbin/init", "/lib/systemd/systemd").
				AddFile("/etc/init.d/"+d.name, "#!/bin/sh\nP=/opt/x/sbin\n$P/"+d.name+"\n", 0o755, 0, 0)
			stock := scanChecks(t, e, hostfs.NewTestHost(m, nil, false))[d.check].Status
			m.AddFile("/opt/x/other.sh", "#!/bin/sh\n"+strings.ReplaceAll(script, "NAME", d.name), 0o755, 0, 0)
			enable(m, "files.service", "[Service]\nExecStart=/opt/x/other.sh\n")
			c := scanChecks(t, e, hostfs.NewTestHost(m, nil, false))[d.check]
			if c.Status != stock {
				t.Errorf("%s, %q: %s (%s), want %s", d.name, script, c.Status, c.Reason, stock)
			}
		}
	}
}

// force-reload can start a server that does not run, as restart does.
func TestInitScriptThatIsRestarted(t *testing.T) {
	t.Parallel()
	for _, d := range ranDaemons {
		for _, action := range []string{"start", "restart", "force-reload"} {
			m := withFiles(scriptHost(d, "D=/etc/init.d\n$D/usual "+action+"\n"), d).
				AddFile("/etc/init.d/usual", "#!/bin/sh\nP=/opt/x/sbin\ncase $1 in\nstart) $P/NAME ;;\nrestart|force-reload) $0 stop; $P/"+d.name+" ;;\nesac\n", 0o755, 0, 0)
			if c := scanChecks(t, builtinEngine(t), hostfs.NewTestHost(m, nil, false))[d.check]; c.Status != engine.StatusError {
				t.Errorf("%s, %s: %s (%s)", d.name, action, c.Status, c.Reason)
			}
		}
	}
}

// A URL is no path of a program, and can have a token.
func TestURLsAreNoPrograms(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"sshd", "in.telnetd"} {
		m := scriptHost(ranDaemons[0], "wget -q https://PLANTED@host.example/x/bin/"+name+" -O /srv/x\nget --from=https://PLANTED@host.example/bin/"+name+"\n")
		services, _, err := readServices(t.Context(), hostfs.NewTestHost(m, nil, false))
		if err != nil {
			t.Fatal(err)
		}
		if got := fmt.Sprintf("%+v", services); strings.Contains(got, "PLANTED") || strings.Contains(got, name) {
			t.Error(got)
		}
	}
}

// Scripts that call themselves, that never end what they begin, or that are far too long: bounded, and never a pass.
func TestServersOfAScriptAreBounded(t *testing.T) {
	// Not parallel: it measures time.
	d := ranDaemons[4]
	for name, script := range map[string]string{
		"a function that calls itself":  "f() { f \"$1 $1 NAME\"; g \"$1$1\"; }\ng() { f \"$1\" NAME; g $1 NAME $1; }\nf NAME\n$P/sbin/NAME\n",
		"functions without an end":      strings.Repeat("f() { \nf NAME $X\n", 2000) + "$P/sbin/NAME\n",
		"quotes without an end":         strings.Repeat("a='$(\n`\n\"\n", 15000) + "\n$P/sbin/NAME\n",
		"substitutions without an end":  strings.Repeat("$(", 60000) + "\n$P/sbin/NAME\n",
		"a value that grows":            "A=NAME\n" + strings.Repeat("A=\"$A $A\"\nf $A\n", 5000) + "$P/sbin/NAME\n",
		"many programs":                 manyPrograms(20000) + "$P/sbin/NAME\n",
		"a script that starts itself":   "P=/etc/init.d\nstart-stop-daemon --exec $P/files -- $1 $1\n$0 NAME$1\n$P/sbin/NAME\n",
		"start-stop-daemon in a circle": "start-stop-daemon --exec start-stop-daemon -- --exec start-stop-daemon -- --exec NAME\n",
	} {
		script = strings.ReplaceAll(script, "NAME", d.name)
		start := time.Now()
		c := scanDaemon(t, d, script)
		if took := time.Since(start); took > 3*time.Minute { // a second; the race detector on a machine of the CI takes sixty times as long
			t.Errorf("%s: took %s", name, took)
		}
		if c.runs(d.name) || c.mayRun(d.name) {
			continue
		}
		t.Errorf("%s: %s is not seen", name, d.name)
	}
}

func manyPrograms(n int) string {
	var b strings.Builder
	for i := range n {
		fmt.Fprintf(&b, "/o/%d\n", i)
	}
	return b.String()
}

func scanDaemon(t *testing.T, d ranDaemon, script string) *daemonRuns {
	t.Helper()
	_, r, err := readServices(t.Context(), hostfs.NewTestHost(scriptHost(d, script), nil, false))
	if err != nil {
		t.Fatal(err)
	}
	if n := len(r.unitFiles.daemonPrograms); n > maxDaemonPrograms {
		t.Errorf("%d programs are kept", n)
	}
	return r.daemonRuns["/etc/init.d/files"]
}

// An open configuration of the usual server still fails beside a server that a script starts. The facts of sshd and snmpd
// are those of all their servers together, and are not known then.
func TestOpenServerBesideAScript(t *testing.T) {
	t.Parallel()
	e := builtinEngine(t)
	open := map[string]string{
		"sshd": "PermitRootLogin yes\n", "snmpd": "agentaddress udp:161\nrocommunity public\n", "vsftpd": "anonymous_enable=YES\n",
		"named": "options { allow-transfer { any; }; };\nzone \"a.example\" { type master; file \"a\"; };\n",
		"smbd":  "[global]\nmap to guest = bad user\n[a]\npath = /srv\nguest ok = yes\n",
	}
	for _, d := range ranDaemons {
		for _, script := range []string{"", "P=/opt/x\n$P/sbin/NAME OPTION\n"} {
			m := withFiles(scriptHost(d, script), d).AddSymlink("/sbin/init", "/lib/systemd/systemd").
				AddFile(d.config, open[d.name], 0o600, 0, 0).AddFile("/usr/sbin/"+d.name, "\x7fELF", 0o755, 0, 0)
			enable(m, "usual.service", "[Service]\nExecStart=/usr/sbin/"+d.name+"\n")
			enable(m, "files.service", "[Service]\nExecStart=/etc/init.d/files\n")
			c := scanChecks(t, e, hostfs.NewTestHost(m, nil, false))[d.check]
			want := engine.StatusFail
			if script != "" && (d.name == "sshd" || d.name == "snmpd") {
				want = engine.StatusError
			}
			if c.Status != want {
				t.Errorf("%s, %q: %s (%s), want %s", d.name, script, c.Status, c.Reason, want)
			}
		}
	}
}
