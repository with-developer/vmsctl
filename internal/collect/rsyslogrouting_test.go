package collect

import (
	"context"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/with-developer/vmsctl/internal/engine"
	"github.com/with-developer/vmsctl/internal/facts"
	"github.com/with-developer/vmsctl/internal/hostfs"
)

// routing is what the facts say, in short: which of auth, authpriv, cron and daemon are logged, and then tcp, driver, mode and auth_mode. "?" is unknown, "-" is empty.
func routing(f engine.Facts, v *RsyslogRouting) string {
	short := func(field string, values map[string]facts.Setting, keys ...string) string {
		var out []string
		for _, key := range keys {
			s, _, _ := strings.Cut(said(f, field, key, values), " ")
			if values[key].Value == "" && s != "?" {
				s = "-"
			}
			out = append(out, s)
		}
		return strings.Join(out, " ")
	}
	return short("logged", v.Logged, "auth", "authpriv", "cron", "daemon") + " | " + short("forwarding", v.Forwarding, "tcp", "driver", "mode", "auth_mode")
}

// rsyslogHost is the Rocky Linux 9 of the fixtures with rsyslog-gnutls, rsyslog-openssl and a file with certificate authorities.
func rsyslogHost(t testing.TB, changes map[string]string) *hostfs.MemFS {
	files := map[string]string{"/usr/lib64/rsyslog/lmnsd_gtls.so": "\x7fELF", "/usr/lib64/rsyslog/lmnsd_ossl.so": "\x7fELF", "/c/ca.pem": "", "/etc/passwd": "root:x:0:0:root:/root:/bin/bash\n", "/etc/group": "root:x:0:\n"}
	maps.Copy(files, changes)
	return logsTimeHost(t, files)
}

// The answers are those of rsyslogd 8.2604 of Rocky Linux 9, which was run with these lines, and thousands of others, to see where the messages of logger go.
func TestRsyslogRouting(t *testing.T) {
	t.Parallel()
	const (
		include = "/etc/rsyslog.d/x.conf"
		stock   = "no yes yes no | "
		none    = "no - - -"
		all     = "yes yes yes yes | "
		unknown = "? ? ? ? | ? ? ? ?"
		good    = all + "yes gtls 1 x509/name"
		plain   = all + "yes - - -"
		file    = `action(type="omfile" file="/var/log/all")` + "\n"
		off     = `action(type="omfile" file="/var/log/x" config.enabled="off")` + "\n"
		forward = `action(type="omfwd" target="logs.example" port="6514" protocol="tcp"`
		tls     = forward + ` streamdriver="gtls" streamdrivermode="1" streamdriverauthmode="x509/name" streamdriver.cafile="/c/ca.pem")` + "\n"
		old     = "$DefaultNetstreamDriverCAFile /c/ca.pem\n$DefaultNetstreamDriver gtls\n$ActionSendStreamDriverMode 1\n$ActionSendStreamDriverAuthMode x509/name\n"
	)
	tests := []struct{ name, lines, want string }{
		{"stock", "", stock + none},

		// What the STIG tells to write.
		{"652030", "auth.*;authpriv.*;daemon.* /var/log/secure", all + none},
		{"652055, the old notation", "*.* @@logs.example:6514", plain},
		{"652055, with the misspelled queue size of the STIG", `*.* action(type="omfwd" target="10.0.0.1" port="6514" protocol="tcp" action.resumeRetryCount="100" queue.type="linkedList" que.size="10000")`, plain},
		{"652040 to 652055, the old notation", old + "*.* @@logs.example:6514", good},
		{"652040 to 652055, RainerScript", tls, good},

		// Settings of the connection.
		{"a mode below zero", forward + ` streamdriver="gtls" streamdrivermode="-1")`, "? yes yes ? | ? ? invalid: -"},
		{"only the first connection gets the names of servers", "$DefaultNetstreamDriverCAFile /c/ca.pem\n$DefaultNetstreamDriver ossl\n$ActionSendStreamDriverMode 1\n$ActionSendStreamDriverAuthMode x509/name\n$ActionSendStreamDriverPermittedPeer a.example\nmail.* @c.example\nauth.* @@a.example\n*.*;auth.none @@b.example", "yes yes yes ? | ? ossl ? ?"},
		{"comments, tabs and a second action", "$DefaultNetstreamDriverCAFile /c/ca.pem\n$DefaultNetstreamDriver\tgtls # x\n$ActionSendStreamDriverMode\t1 # x\n  $ActionSendStreamDriverAuthMode   x509/name\n*.*\t@@logs.example:1 # x\n*.* @@(o)[2001:db8::1]:2;RSYSLOG_ForwardFormat", good},
		{"the old notation does not count for RainerScript", old + forward + ")", all + "yes gtls - -"},
		{"the default driver counts for lines before it", tls[:len(tls)-2] + ")\n" + forward + ` streamdrivermode="1" streamdriverauthmode="x509/name")` + "\nglobal(defaultNetstreamDriver=\"gtls\" defaultNetstreamDriverCAFile=\"/c/ca.pem\")", good},
		{"settings after the action", "*.* @@logs.example\n" + old, all + "yes gtls - -"},
		{"no way to check the server", forward + ` streamdriver="gtls" streamdrivermode="1" streamdriver.cafile="/c/ca.pem")`, all + "yes gtls 1 -"},
		{"plain text", forward + ` streamdriver="gtls" streamdrivermode="0" streamdriverauthmode="anon")`, all + "yes gtls 0 anon"},
		{"another driver", forward + ` streamdriver="ossl" streamdrivermode="1" streamdriverauthmode="x509/name" streamdriverpermittedpeers="logs.example" streamdriver.cafile="/c/ca.pem")`, all + "yes ossl 1 x509/name"},
		{"names with a dot", forward + ` streamdriver.name="gtls" streamdriver.mode="1" streamdriver.authmode="x509/name")`, all + "yes gtls ? ?"},
		{"the driver's name with a dot", forward + ` streamdriver.name="gtls" streamdrivermode="1" streamdriverauthmode="x509/name" streamdriver.cafile="/c/ca.pem")`, good},
		{"in the module", `module(load="builtin:omfwd" streamdriver.name="gtls" streamdriver.mode="1")` + "\n" + forward + ")", plain},
		{"numbers", strings.ReplaceAll(old, " 1\n", " 01,\n") + "*.* @@logs.example", good},
		{"one of two is plain", tls + forward + ")", plain},
		{"one of two is plain, perhaps for audit records", tls + "if $programname == 'auditd' then " + forward + ")", all + "yes ? ? ?"},
		{"two defaults", tls + "$DefaultNetstreamDriver ossl\nglobal(defaultNetstreamDriver=\"gtls\")", unknown},

		// Nothing gets there: the driver refuses.
		{"a mode without a driver", forward + ` streamdrivermode="1" streamdriverauthmode="x509/name")`, "? yes yes ? | ? - ? ?"},
		{"a driver in quotes", strings.Replace(old, "gtls", `"gtls"`, 1) + "*.* @@logs.example", "? yes yes ? | ? invalid: ? ?"},
		{"a mode that is not there", forward + ` streamdriver="gtls" streamdrivermode="2")`, "? yes yes ? | ? ? 2 -"},
		{"ossl without the name of the server", forward + ` streamdriver="ossl" streamdrivermode="1")`, "? yes yes ? | ? ossl ? -"},
		{"and all messages wait for it", forward + ` streamdrivermode="1" action.resumeretrycount="-1")` + "\n" + file, "? ? ? ? | ? - ? -"},

		{"a global() that rsyslogd refuses", strings.Replace(tls, ` streamdriver="gtls"`, "", 1) + `global(defaultNetstreamDriver="gtls" net.enableDNS="no")`, unknown},
		{"one that takes the settings of another with it", "global(defaultNetstreamDriver=\"gtls\")\n" + forward + ")\nglobal(maxMessageSize=\"64kb\")", unknown},
		{"a user for rsyslogd that is not there", "global(privDrop.user.name=\"nobody2\")\n*.* /var/log/all", unknown},
		{"a cipher that is none", forward + ` streamdriver="gtls" streamdrivermode="1" gnutlsprioritystring="NORMAL:+NULL")`, unknown},
		{"another list of ciphers", forward + ` streamdriver="gtls" streamdrivermode="1" streamdriverauthmode="x509/name" gnutlsprioritystring="NORMAL:-VERS-TLS1.0:+COMP-NULL" streamdriver.cafile="/c/ca.pem")`, good},

		// Where messages go.
		{"UDP", "*.* @logs.example", all + none},
		{"only mail", "mail.* " + tls, stock + none},
		{"only some audit records", "auth.* " + tls, "yes yes yes no | ? ? ? ?"},
		{"UDP by default", strings.Replace(forward, ` protocol="tcp"`, ")", 1), all + none},
		{"the host itself", "*.* @@127.0.0.1:6514\n*.* @@localhost", stock + none},
		{"a device", "*.* /dev/console\n*.* |/run/pipe\n*.* :omusrmsg:*\n*.* root", stock + none},
		{"another module", "*.* :ommysql:db.example,Syslog,rsyslog,hunter2", "? yes yes ? | ? ? ? ?"},
		{"only authentication over TCP", "auth,authpriv.* @@logs.example", "yes yes yes no | ? - - -"},
		{"all audit records over TCP", "*.info @@logs.example", "no yes yes no | yes - - -"},
		{"two halves", "auth.* @@a.example\n*.*;auth.none @@b.example", plain},
		{"half over UDP", "auth.* @@a.example\n*.*;auth.none @b.example", all + "? - - -"},
		{"a file with names from messages", "template(name=\"f\" type=\"string\" string=\"/var/log/%syslogfacility-text%\")\n$template g,\"/var/log/%PROGRAMNAME:::lowercase%\"\nauth.* ?g\ndaemon.* action(type=\"omfile\" dynafile=\"f\")", all + none},

		{"other names of the host itself", "*.* @@127.1\n*.* @@[::ffff:127.0.0.1]:6514\n*.* @@[0:0:0:0:0:0:0:1]:6514", stock + none},
		{"a template with an option that is not on or off", "template(name=\"t\" type=\"string\" string=\"%msg%\" option.json=\"yes\")\n*.* /var/log/all;t", unknown},
		{"a template with two formats", "template(name=\"t\" type=\"string\" string=\"%msg%\" option.json=\"on\" option.sql=\"on\")\n*.* /var/log/all;t", unknown},
		{"a template with one", "template(name=\"t\" type=\"string\" string=\"%msg%\" option.json=\"on\" option.sql=\"off\")\n*.* /var/log/all;t", all + none},
		{"only when another action fails", "$ActionExecOnlyWhenPreviousIsSuspended on\n*.* /var/log/all", "? yes yes ? | " + none},
		{"and no longer", "$ActionExecOnlyWhenPreviousIsSuspended on\n*.* /var/log/x\n$ActionExecOnlyWhenPreviousIsSuspended off\n*.* /var/log/all", all + none},
		{"rsyslogd takes no capital letters there", "$ActionExecOnlyWhenPreviousIsSuspended ON\n*.* /var/log/all", all + none},
		{"once in a while, and no longer", "$ActionExecOnlyOnceEveryInterval 9\n*.* /var/log/x\n$ActionExecOnlyOnceEveryInterval 0\n*.* /var/log/all", all + none},
		{"every message", `*.* action(type="omfile" file="/var/log/all" action.execonlyeverynthtime="1")`, all + none},
		{"every second message", `*.* action(type="omfile" file="/var/log/all" action.execonlyeverynthtime="2")`, "? yes yes ? | " + none},
		{"a queue that throws messages away", `*.* action(type="omfile" file="/var/log/all" queue.type="LinkedList" queue.discardmark="1" queue.discardseverity="0")`, "? yes yes ? | " + none},
		{"a queue that does so when it is full", `*.* action(type="omfile" file="/var/log/all" queue.type="LinkedList" queue.size="10000" queue.discardmark="9000" queue.discardseverity="0")`, all + none},
		{"the same in the old notation", "$ActionQueueType LinkedList\n$ActionQueueDiscardSeverity 0\n$ActionQueueDiscardMark 1\n*.* /var/log/all", "? yes yes ? | " + none},
		{"and for all messages", "*.* /var/log/all\n$MainMsgQueueDiscardSeverity 0\n$MainMsgQueueSize 5", unknown},

		// Selectors.
		{"priorities", "*.*;auth.!=debug;daemon.!err;daemon.=emerg /var/log/all", "no yes yes yes | " + none},
		{"none comes last", "daemon.*;*.none /var/log/all", stock + none},
		{"none comes first", "*.none;daemon.debug /var/log/all", "no yes yes yes | " + none},
		{"lists", "auth,AUTHPRIV.*;Daemon.7 -/var/log/all", all + none},

		// What stops messages. This comes before the lines of the stock file.
		{"stop", "authpriv.* stop\ncron.* ~", "no no no no | " + none},
		{"stop after a line of its own", "*.* /var/log/all\n& stop", all + none},
		{"stop for some", ":msg, contains, \"x\" stop", "no ? ? no | " + none},
		{"stop for others", "if $syslogfacility-text == 'cron' then { if $msg contains 'x' then { " + file + "stop } }", "no yes yes no | " + none},
		{"continue", "*.* continue\n*.* { continue\n" + file + "}", all + none},
		{"without a filter, only the first of what & joins counts", file + "& stop\n*.* @@logs.example", plain},
		{"but all of them at the end", "$IncludeConfig /etc/none/*.conf\ntemplate(name=\"x\" type=\"string\" string=\"x\")\n" + file + "& stop", all + none},

		// Expressions.
		{"facilities", "if $syslogfacility-text == 'auth' or $syslogfacility == 3 then /var/log/all", all + none},
		{"another facility", "if $syslogfacility-text == 'local0' then { action(type=\"omfile\" file=\"/var/log/x\") stop }\n*.* /var/log/all", all + none},
		{"names that no message has", "if $syslogfacility-text == 'security' or $syslogseverity-text == 'warn' then /var/log/all", "? yes yes ? | " + none},
		{"severities", "if $syslogseverity <= 7 then /var/log/all", all + none},
		{"and and or are equal", "if $syslogfacility == 4 or $syslogfacility == 3 and $syslogseverity < 7 then /var/log/all", stock + none},
		{"not binds first", "if not $syslogfacility-text == 'cron' then /var/log/all", "? yes yes ? | " + none},
		{"else", "if not ($syslogfacility-text == 'cron') then { if prifilt(\"auth.*\") then { continue } else " + file + "} else stop", "no yes no yes | " + none},
		{"another program", "if $programname != 'sshd' then /var/log/all", "? yes yes ? | " + none},
		{"set", "set $.x = $msg & \"y\";\nreset $.x = 1 + (2 * 3);\nunset $.x;\n" + file, all + none},

		// Rulesets.
		{"a ruleset", "ruleset(name=\"All\") { " + file + "stop }\ncall all", "yes yes yes yes | " + none},
		{"what it stops", "ruleset(name=\"all\") {\nauth.* /var/log/auth\nstop }\ncall all", "yes no no no | " + none},
		{"with a queue it stops a copy", "ruleset(name=\"all\" queue.type=\"LinkedList\") { stop }\ncall all", stock + none},
		{"a queue that is none", "ruleset(name=\"all\" queue.type=\"direct\") { stop }\ncall all", "no no no no | " + none},
		{"nothing calls it", "ruleset(name=\"other\") { " + tls + "}", stock + "? ? ? ?"},
		{"nothing calls it, and its settings are not right", "ruleset(name=\"other\") { " + forward + ") }", stock + "? - - -"},
		{"a queue of the old notation", "$RuleSet other\n$RulesetCreateMainQueue on\n*.* stop\n$RuleSet RSYSLOG_DefaultRuleset\n*.* call other\n*.* /var/log/all", all + none},
		{"and one that is none", "$MainMsgQueueType Direct\n$RuleSet other\n$RulesetCreateMainQueue on\n*.* stop\n$RuleSet RSYSLOG_DefaultRuleset\n*.* call other\n*.* /var/log/all", "no no no no | " + none},
		{"the old notation", "$RuleSet other\n*.* @@logs.example\n$RuleSet RSYSLOG_DefaultRuleset", stock + "? - - -"},
		{"one that comes later", "call late\nruleset(name=\"late\") { " + file + "}", all + none},
		{"one that calls itself", "ruleset(name=\"all\") { " + file + "call all }\ncall all", unknown},
		{"one that is not there", "call nothing", unknown},
		{"a name of one letter", "ruleset(name=\"r\") { " + file + "}\ncall r", unknown},
		{"rsyslogd crashes", "ruleset(name=\"all\") { " + off + file + "}\ncall all", unknown},
		{"rsyslogd crashes, with a filter", "ruleset(name=\"all\") { if $msg contains 'x' then { continue }\n" + file + "}\ncall all", unknown},
		{"the journal has a ruleset of its own", "input(type=\"imjournal\" ruleset=\"x\")", unknown},
		{"the default ruleset is another one", "ruleset(name=\"all\") { " + file + "}\n$DefaultRuleset all", all + none},

		// Actions that do not get everything, or are turned off.
		{"off", off + `action(type="omfile" file="/var/log/x" config.enabled="on")`, all + none},
		{"every tenth message", `action(type="omfile" file="/var/log/x" action.execonlyeverynthtime="10")`, "? yes yes ? | " + none},
		{"every tenth message, the old notation", "$ActionExecOnlyEveryNthTime 10\nauth.* /var/log/x\ndaemon.* /var/log/x", "? yes yes yes | " + none},
		{"when another one fails", "$ActionExecOnlyWhenPreviousIsSuspended on\n*.* /var/log/x", "? yes yes ? | " + none},
		{"a template that comes later", "*.* /var/log/x;late\ntemplate(name=\"late\" type=\"string\" string=\"%msg%\")", unknown},
		{"a template that rsyslogd refuses", "template(name=\"t\" type=\"string\" string=\"%mgs%\")\n*.* /var/log/x;t", unknown},
		{"a template as a list", "template(name=\"t\" type=\"list\") { property(name=\"timestamp\" dateFormat=\"rfc3339\") constant(value=\"\\n\") }\n*.* /var/log/x;t", all + none},
		{"a property that rsyslogd refuses", "template(name=\"t\" type=\"list\") { property(name=\"timestamp\" dateFormat=\"iso\") }\n*.* /var/log/x;t", unknown},
		{"a wrong value", `action(type="omfile" file="/var/log/x" sync="yes")`, unknown},
		{"another protocol", `action(type="omfwd" target="logs.example" protocol="tls")`, unknown},
		{"no host", `action(type="omfwd" protocol="tcp")`, unknown},
		{"no file", `action(type="omfile")`, unknown},
		{"an owner that is not there", "$FileOwner syslog\n*.* /var/log/x", unknown},
		{"a full name of the module", `action(type="builtin:omfwd" target="logs.example" protocol="tcp")`, unknown},

		// What cannot be read ends it.
		{"a selector", "bogus.* /var/log/x", unknown},
		{"a directive in the middle", "*.* { /var/log/x\n$RuleSet y\n}", unknown},
		{"no end", "*.* { /var/log/x", unknown},
		{"no end of a parameter", `action(type="omfile" file="/var/log/x)`, unknown},
		{"no end of a comment", "/* x", unknown},
		{"a line that goes on in an object", "action(type=\"omfile\" \\\n  file=\"/var/log/x\")", all + none},
		{"a line that goes on in an object, before others", "action(type=\"omfile\" \\\n  file=\"/var/log/x\"\n  sync=\"on\")", unknown},
		{"a line that goes on", "auth.*;\\\n   daemon.*  \\\n /var/log/x", all + none},
		{"comments", "/* *.* stop\n*/ # *.* stop\n*.* /var/log/x # stop", all + none},
		{"a parameter twice", `action(type="omfile" file="/var/log/x" file="/var/log/y")`, unknown},
		{"from outside", "action(type=\"omfile\" file=`echo $FILE`)", unknown},
		{"a file that is missing", "$IncludeConfig /etc/none.conf", unknown},
		{"a file that is missing, optional", `include(file="/etc/none.conf" mode="optional")` + "\n" + file, all + none},
		{"itself", "$IncludeConfig " + include, unknown},
		{"foreach", "foreach ($.x in $!y) do { stop }", unknown},
		// Settings that rsyslogd takes, or refuses, with messages lost. Only what is known to be harmless passes.
		{"a mode of the driver that is not sent anywhere", forward + ` streamdriver.cafile="/c/ca.pem")`, "? yes yes ? | ? - - -"},
		{"names of servers without TLS", "$ActionSendStreamDriverPermittedPeer logs.example\n*.* @@logs.example", "? yes yes ? | ? - - -"},
		{"every server is the right one", tls[:len(tls)-2] + ` streamdriverpermittedpeers=["logs.example", "*.*.*"])`, unknown},
		{"the server is checked without authorities", forward + ` streamdriver="gtls" streamdrivermode="1" streamdriverauthmode="x509/name")`, "? yes yes ? | ? ? ? ?"},
		{"the server is not checked, without authorities", forward + ` streamdriver="gtls" streamdrivermode="1" streamdriverauthmode="anon")`, all + "yes gtls 1 anon"},
		{"authorities that are missing", tls + `global(defaultNetstreamDriverCAFile="/c/none.pem")`, "? yes yes ? | ? ? ? ?"},
		{"a certificate that is missing", tls[:len(tls)-2] + ` streamdriver.certfile="/c/none.pem" streamdriver.keyfile="/c/none.key")`, "? yes yes ? | ? ? ? ?"},
		{"a connection that never works holds up the others", "$ActionResumeRetryCount -1\n$DefaultNetstreamDriver gtls\n$ActionSendStreamDriverMode 1\n$ActionSendStreamDriverAuthMode x509/name\n*.* @@logs.example\n*.* /var/log/x", "? ? ? ? | ? ? ? ?"},
		{"but not with a queue", "$ActionQueueType LinkedList\n$ActionResumeRetryCount -1\n$DefaultNetstreamDriver gtls\n$ActionSendStreamDriverMode 1\n$ActionSendStreamDriverAuthMode x509/name\n*.* @@logs.example\n*.* /var/log/x", all + "? ? ? ?"},
		{"but not with the queue of another action", "$ActionQueueType LinkedList\n$ActionResumeRetryCount -1\n" + file + "*.* |/run/x", unknown},
		{"a pipe that nobody reads holds up the others", "$ActionResumeRetryCount -1\n*.* |/dev/xconsole\n" + file, unknown},
		{"a pipe that nobody reads", `action(type="ompipe" pipe="/run/x" action.resumeRetryCount="-1" queue.type="LinkedList")` + "\n" + file, all + none},
		{"it stops at an error", `global(abortOnUncleanConfig="on")` + "\n" + file, unknown},
		{"it stops at an error, the old notation", "$AbortOnUncleanConfig on\n" + file, unknown},
		{"it goes on after an error", "$AbortOnUncleanConfig off\n" + file, all + none},
		{"another user", "$PrivDropToUser daemon\n" + file, unknown},
		{"another user, by number", `global(privdrop.user.id="2")` + "\n" + file, unknown},
		{"another group", "$PrivDropToGroupID 2\n" + file, unknown},
		{"the same user", "$PrivDropToUser root\n$PrivDropToGroup root\n$PrivDropToUserID 0\n" + file, all + none},
		{"a limit for the size", `action(type="omfile" file="/var/log/x" rotation.sizeLimit="1g" rotation.sizeLimitCommand="/bin/x")`, "? yes yes ? | " + none},
		{"compressed", `action(type="omfile" file="/var/log/x" zipLevel="6")`, "? yes yes ? | " + none},
		{"compressed on the way", forward + ` zipLevel="6")`, plain},
		{"a buffer of nothing", `action(type="omfile" file="/var/log/x" ioBufferSize="0")`, unknown},
		{"what the documentation of Red Hat has for a busy host", `action(type="omfile" file="/var/log/x" asyncWriting="on" ioBufferSize="64k" flushOnTXEnd="off" flushInterval="1" queue.type="LinkedList" queue.size="50000" queue.workerThreads="4" queue.dequeueBatchSize="1024")`, all + none},
		{"an unknown parameter", `action(type="omfile" file="/var/log/x" action.externalState.file="/x")`, unknown},
		{"a template without a name", `action(type="omfile" file="/var/log/x" template="")`, unknown},
		{"a batch of nothing", `main_queue(queue.dequeueBatchSize="0")` + "\n" + file, unknown},
		{"only at night", `action(type="omfile" file="/var/log/x" queue.type="LinkedList" queue.dequeueTimeBegin="1" queue.dequeueTimeEnd="2")`, unknown},
		{"only at night, the old notation", "$MainMsgQueueDequeueTimeBegin 1\n" + file, unknown},
		{"a queue on the disk", "$WorkDirectory /etc\n$ActionQueueType LinkedList\n$ActionQueueFileName fwd\n$ActionQueueMaxDiskSpace 1g\n$ActionQueueSaveOnShutdown on\n$ActionResumeRetryCount -1\n*.* @@logs.example", plain},
		{"a queue on a disk that is missing", `action(type="omfile" file="/var/log/x" queue.type="Disk" queue.filename="x" queue.spoolDirectory="/srv/none")`, unknown},
		{"another socket", "$SystemLogSocketName /run/x\n" + file, unknown},
		{"few files", "$MaxOpenFiles 3\n" + file, unknown},
		{"a parser that not every message suits", "$RulesetParser rsyslog.rfc5424\n" + file, unknown},
		{"another network", forward + ` networkNamespace="x")`, unknown},
		{"another device", forward + ` device="eth9")`, unknown},
		{"directives for other inputs", "$ModLoad imudp\n$UDPServerAddress 127.0.0.1\n$UDPServerRun 514\n$InputFilePollInterval 10\n" + file, all + none},
		{"a port of letters", forward[:len(forward)-len(`port="6514" protocol="tcp"`)] + `port="XXX" protocol="tcp")`, unknown},
		{"a port that is too large", "*.* @@logs.example:65536", unknown},
		{"no directories", "$CreateDirs off\n*.* /var/log/none/x", stock + none},
		{"no directories, in an action", `action(type="omfile" file="/var/log/none/x" createDirs="off")`, stock + none},
		{"no directories, but it is there", "$CreateDirs off\n*.* /etc/x", all + none},
		{"a file of the kernel", "*.* /proc/kmsg", stock + none},
		{"a file in a home directory", "*.* /root/x", "? yes yes ? | " + none},
		{"a directory in place of a file", "*.* /etc", stock + none},

		// Templates.
		{"the parts of a property", "$template t,\"%timestamp:::date-rfc3339% %HOSTNAME:1:32% %syslogtag%%msg:::sp-if-no-1st-sp%%msg:::drop-last-lf% %msg:F,58:2% %msg:2:$% %$!% %$.x% %$!a!b:::json:a%\\n\"\n*.* /var/log/x;t", all + none},
		{"a regular expression", "$template t,\"%msg:R,ERE,1,DFLT:([a-z]+)--end%\\n\"\n*.* /var/log/x;t", all + none},
		{"a field without its end", "$template t,\"%msg:F,58%\\n\"\n*.* /var/log/x;t", unknown},
		{"an expression without its end", "$template t,\"%msg:R,ERE,1,DFLT:x%\\n\"\n*.* /var/log/x;t", unknown},
		{"an expression with a part that is not there", "$template t,\"%msg:R,ERE,99,DFLT:x--end%\\n\"\n*.* /var/log/x;t", unknown},
		{"an expression of an unknown kind", "$template t,\"%msg:R,XXX,1,DFLT:x--end%\\n\"\n*.* /var/log/x;t", unknown},
		{"an expression that is wrong", "$template t,\"%msg:R,ERE,1,DFLT:([a--end%\\n\"\n*.* /var/log/x;t", unknown},
		{"a part that ends before it begins", `template(name="t" type="list") { property(name="msg" position.from="5" position.to="1") }` + "\n*.* /var/log/x;t", unknown},
		{"a quote in the text", "$template t,\"\"%msg%\\n\"\n*.* /var/log/x;t", unknown},
		{"a template of nothing", "$template t,\"\"\n*.* /var/log/x;t", unknown},
		{"a driver without a name", forward + ` streamdriver.name="")`, unknown},
		{"a constant in a format that is for properties", `template(name="t" type="list") { constant(value="x" format="json") }` + "\n*.* /var/log/x;t", unknown},

		// Ways that end in the same place.
		{"haproxy", "cron.* {\n:programname, startswith, \"haproxy\" /var/log/haproxy.log\n& stop\n}", "no yes yes no | " + none},
		{"haproxy, before everything", "if $programname startswith \"haproxy\" then /var/log/haproxy.log\n& stop", "? yes yes ? | " + none},
		{"both ways of a filter", "if $msg contains 'x' then " + file + "else /var/log/y", all + none},
		{"both ways of a filter, one to a device", "if $msg contains 'x' then " + file + "else /dev/null", "? yes yes ? | " + none},
		{"both ways of a filter, over TCP", "if $hostname == 'a' then @@a.example\nelse @@b.example", plain},
		{"one way stops before", "if $msg contains 'x' then stop\n" + file, "? ? ? ? | " + none},
		{"one way stops in a ruleset", "ruleset(name=\"rr\") { if $msg contains 'x' then { " + file + "stop } }\ncall rr\n*.* /var/log/y", all + none},
		{"$ResetConfigVariables", old + "$ResetConfigVariables\n*.* @@logs.example", unknown},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			v, f := collectOf[RsyslogRouting](t, rsyslogRoutingCollector{}, rsyslogHost(t, map[string]string{
				include: tt.lines + "\n",
			}), false)
			if got := routing(f, v); got != tt.want || !v.Present {
				t.Errorf("%s\nwant %s\n%+v\n%q", got, tt.want, v, f.Skipped)
			}
			noHunter2(t, f)
		})
	}
}

// Of the facts the evidence shows where they come from, and the errors say what to look at.
func TestRsyslogRoutingEvidence(t *testing.T) {
	t.Parallel()
	const include = "/etc/rsyslog.d/x.conf"
	tests := []struct{ lines, field, key, want string }{
		{"", "logged", "auth", "no | only some of the messages: /etc/rsyslog.conf:49"},
		{"", "logged", "cron", "yes | /etc/rsyslog.conf:58"},
		{"", "forwarding", "tcp", "no | nothing is sent to another host"},
		{"\n\n*.* @@logs.example", "logged", "auth", "yes | " + include + ":3, /etc/rsyslog.conf:49"},
		{"\n\n*.* @@logs.example", "forwarding", "tcp", "yes | " + include + ":3"},
		{"*.* @logs.example", "forwarding", "tcp", "no | over UDP: " + include + ":1"},
		{"*.* @logs.example", "forwarding", "driver", " | " + include + ":1 (over UDP, without encryption)"},
		{"$DefaultNetstreamDriver hunter2\n*.* @@logs.example", "forwarding", "driver", "invalid: another value | " + include + ":2 (nothing is sent: its network stream driver is not one of rsyslog, or does not take its mode, authentication mode or another setting)"},
		{"foreach", "logged", "auth", "? " + include + ":1: " + rsyslogNotRead},
	}
	for _, tt := range tests {
		v, f := collectOf[RsyslogRouting](t, rsyslogRoutingCollector{}, rsyslogHost(t, map[string]string{include: tt.lines + "\n"}), false)
		values := v.Logged
		if tt.field == "forwarding" {
			values = v.Forwarding
		}
		if got := said(f, tt.field, tt.key, values); got != tt.want {
			t.Errorf("%q: %s.%s is %q, not %q", tt.lines, tt.field, tt.key, got, tt.want)
		}
		noHunter2(t, f)
	}
}

func TestRsyslogRoutingHost(t *testing.T) {
	t.Parallel()
	collect := func(changes map[string]string) (string, engine.Facts, *RsyslogRouting) {
		v, f := collectOf[RsyslogRouting](t, rsyslogRoutingCollector{}, rsyslogHost(t, changes), false)
		noHunter2(t, f)
		return routing(f, v), f, v
	}
	if _, f, v := collect(map[string]string{rsyslogConf: "\x00"}); v.Present || len(f.Unknown) > 0 {
		t.Errorf("no rsyslog: %+v %+v", v, f)
	}
	if _, f, _ := collect(map[string]string{rsyslogConf: "\x00", "/etc/sysconfig/rsyslog": "SYSLOGD_OPTIONS=\"-f /srv/hunter2\"\n"}); !slices.Equal(f.Unknown, []string{"present"}) {
		t.Errorf("no rsyslog.conf, and another file: %+v", f)
	}
	if got, f, _ := collect(map[string]string{"/etc/sysconfig/rsyslog": "SYSLOGD_OPTIONS=\"-f /srv/hunter2\"\n"}); got != "? ? ? ? | ? ? ? ?" {
		t.Errorf("another file: %s %+v", got, f)
	}
	const tls = `action(type="omfwd" target="logs.example" port="6514" protocol="tcp" streamdriver="gtls" streamdrivermode="1" streamdriverauthmode="x509/name" streamdriver.cafile="/c/ca.pem")` + "\n"
	// Without an input for them, no message of the host comes to rsyslogd.
	for conf, want := range map[string]string{
		"*.* /var/log/x\n": "no no no no | no - - -",
		"module(load=\"imuxsock\" syssock.use=\"off\")\n*.* @@logs.example\n":                                                 "no no no no | no - - -",
		"$ModLoad imuxsock\n$OmitLocalLogging on\n*.* @@logs.example\n":                                                       "no no no no | no - - -",
		"$ModLoad imuxsock.so\n*.* @@logs.example\n":                                                                          "yes yes yes yes | yes - - -",
		"module(load=\"imuxsock\")\n*.* @@logs.example\n":                                                                     "yes yes yes yes | yes - - -",
		"module(load=\"imfile\")\ninput(type=\"imfile\" file=\"/var/log/audit/audit.log\" tag=\"audit\")\n" + tls:             "no no no no | ? ? ? ?",
		"module(load=\"imfile\")\n*.* @@logs.example\n":                                                                       "no no no no | ? - - -",
		"module(load=\"imuxsock\" syssock.use=\"off\")\ninput(type=\"imuxsock\" socket=\"/dev/log\")\n*.* /var/log/x\n":       "? ? ? ? | ? ? ? ?",
		"module(load=\"imuxsock\" syssock.use=\"off\")\ninput(type=\"imuxsock\" socket=\"/srv/x/dev/log\")\n*.* /var/log/x\n": "no no no no | no - - -",
		"module(load=\"imuxsock\" syssock.use=\"off\")\n$ModLoad imuxsock\n*.* /var/log/x\n":                                  "no no no no | no - - -",
		"module(load=\"imuxsock\")\nmodule(load=\"imuxsock\" syssock.use=\"off\")\n*.* /var/log/x\n":                          "yes yes yes yes | no - - -",
		"module(load=\"/usr/lib64/rsyslog/imuxsock.so\" syssock.use=\"off\")\nmodule(load=\"imuxsock\")\n*.* /var/log/x\n":    "? ? ? ? | ? ? ? ?",
		"module(load=\"imuxsock\" syssock.name=\"/run/x\")\n*.* /var/log/x\n":                                                 "no no no no | no - - -",
		"module(load=\"imuxsock\" syssock.name=\"/run/systemd/journal/syslog\")\n*.* /var/log/x\n":                            "yes yes yes yes | no - - -",
		"module(load=\"imuxsock\" syssock.ratelimit.interval=\"5s\")\n*.* /var/log/x\n":                                       "? ? ? ? | ? ? ? ?",
		"module(load=\"imjournal\" ignorepreviousmessages=\"yes\")\n*.* /var/log/x\n":                                         "? ? ? ? | ? ? ? ?",
		"module(load=\"imjournal\" ratelimit.burst=\"0\")\n*.* /var/log/x\n":                                                  "? ? ? ? | ? ? ? ?",
		"module(load=\"imjournal\" ratelimit.burst=\"0\" ratelimit.interval=\"0\")\n*.* /var/log/x\n":                         "yes yes yes yes | no - - -",
		"$ModLoad imuxsock\n$SystemLogRateLimitBurst 0\n$SystemLogRateLimitInterval 5\n*.* /var/log/x\n":                      "? ? ? ? | ? ? ? ?",
		"$ModLoad imuxsock\n$SystemLogRateLimitBurst 1\n$SystemLogRateLimitInterval 5\n*.* /var/log/x\n":                      "? ? ? ? | ? ? ? ?",
		"$ModLoad imuxsock\n$SystemLogRateLimitBurst 500\n$SystemLogRateLimitInterval 2\n*.* /var/log/x\n":                    "yes yes yes yes | no - - -",
		"module(load=\"imjournal\" ratelimit.name=\"x\")\n*.* /var/log/x\n":                                                   "? ? ? ? | ? ? ? ?",
		"module(load=\"imjournal\" statefile=\"\")\n*.* /var/log/x\n":                                                         "? ? ? ? | ? ? ? ?",
		"module(load=\"imjournal\")\nmodule(load=\"imfile\")\nruleset(name=\"a\") { action(type=\"omfwd\" target=\"logs.example\" port=\"514\" protocol=\"udp\") }\ninput(type=\"imfile\" file=\"/var/log/audit/audit.log\" tag=\"a\" ruleset=\"a\")\n" + tls: "yes yes yes yes | ? ? ? ?",
		"$ModLoad imuxsock\n$SystemLogRateLimitBurst 0\n*.* /var/log/x\n": "yes yes yes yes | no - - -",
	} {
		if got, f, _ := collect(map[string]string{rsyslogConf: conf}); got != want {
			t.Errorf("%q: %s, not %s: %+v", conf, got, want, f)
		}
	}
	m := rsyslogHost(t, map[string]string{"/etc/rsyslog.d/x.conf": "\n"})
	m.SetError("/etc/rsyslog.d/x.conf", fsErrPermission)
	if v, f := collectOf[RsyslogRouting](t, rsyslogRoutingCollector{}, m, false); routing(f, v) != "? ? ? ? | ? ? ? ?" {
		t.Errorf("a file that cannot be read: %+v", f)
	}
}

// What is on the disk and in the unit of rsyslogd decides too.
func TestRsyslogRoutingDisk(t *testing.T) {
	t.Parallel()
	const (
		include = "/etc/rsyslog.d/x.conf"
		good    = "yes yes yes yes | yes gtls 1 x509/name"
		tls     = `action(type="omfwd" target="logs.example" port="6514" protocol="tcp" streamdriver="gtls" streamdrivermode="1" streamdriverauthmode="x509/name" streamdriver.cafile="/c/ca.pem")` + "\n"
		all     = "*.* /var/log/x\n"
		logged  = "yes yes yes yes | no - - -"
		stock   = "no yes yes no | no - - -"
		unknown = "? ? ? ? | ? ? ? ?"
		dropIn  = "/etc/systemd/system/rsyslog.service.d/x.conf"
	)
	for _, tt := range []struct {
		name    string
		changes map[string]string
		want    string
	}{
		{"everything is there", map[string]string{include: tls}, good},
		{"without rsyslog-gnutls", map[string]string{include: tls, "/usr/lib64/rsyslog/lmnsd_gtls.so": "\x00"}, "? yes yes ? | ? ? ? ?"},
		{"without rsyslog-openssl", map[string]string{include: strings.Replace(tls, `"gtls"`, `"ossl" streamdriverpermittedpeers="logs.example"`, 1), "/usr/lib64/rsyslog/lmnsd_ossl.so": "\x00"}, "? yes yes ? | ? ossl ? ?"},
		{"without the authorities", map[string]string{include: tls, "/c/ca.pem": "\x00"}, "? yes yes ? | ? ? ? ?"},
		{"a directory with a slash", map[string]string{rsyslogConf: "$ModLoad imuxsock\n$IncludeConfig /etc/rsyslog.d/\n", include: all}, logged},
		{"a directory with a slash, RainerScript", map[string]string{rsyslogConf: "$ModLoad imuxsock\ninclude(file=\"/etc/rsyslog.d/\")\n", include: all, "/etc/rsyslog.d/.a.conf": "*.* stop\n"}, logged},
		{"every file of a directory", map[string]string{rsyslogConf: "$ModLoad imuxsock\n$IncludeConfig /etc/rsyslog.d/\n", include: all, "/etc/rsyslog.d/a.conf~": "*.* stop\n"}, "no no no no | no - - -"},
		{"a directory without a slash", map[string]string{rsyslogConf: "$ModLoad imuxsock\n$IncludeConfig /etc/rsyslog.d\n", include: all}, logged},
		{"a directory in a directory", map[string]string{rsyslogConf: "$ModLoad imuxsock\n$IncludeConfig /etc/rsyslog.d/\n", "/etc/rsyslog.d/a/x": all}, logged},
		{"a link to nothing", map[string]string{include: all, "/var/log/x": "\x00/dev/null"}, stock},
		{"a link to a directory of the kernel", map[string]string{include: "*.* /var/log/d/x\n", "/var/log/d": "\x00../../proc"}, stock},
		{"a link to another disk", map[string]string{include: all, "/var/log": "\x00/srv/log", "/srv/log/y": ""}, logged},
		{"a link through a link", map[string]string{include: all, "/var/log/x": "\x00d/../y", "/var/log/y": "", "/var/log/d": "\x00/srv/e/f", "/srv/e/f/z": "", "/srv/e/y": "\x00/dev/null"}, "? yes yes ? | no - - -"},
		{"links in a circle", map[string]string{include: all, "/var/log/x": "\x00y", "/var/log/y": "\x00x"}, "? yes yes ? | no - - -"},
		{"only version 4", map[string]string{include: "*.* @@[2001:db8::1]:514\n", "/etc/sysconfig/rsyslog": "SYSLOGD_OPTIONS=\"-4\"\n"}, unknown},
		{"only version 4, to such an address", map[string]string{include: "*.* @@192.0.2.1:514\n", "/etc/sysconfig/rsyslog": "SYSLOGD_OPTIONS=\"-4\"\n"}, "yes yes yes yes | yes - - -"},
		{"it only checks the configuration", map[string]string{include: all, "/etc/sysconfig/rsyslog": "SYSLOGD_OPTIONS=\"-N1\"\n"}, unknown},
		{"other modules", map[string]string{include: all, "/etc/sysconfig/rsyslog": "RSYSLOG_MODDIR=/srv/hunter2\n"}, unknown},
		{"another user", map[string]string{include: all, dropIn: "[Service]\nUser=syslog\n"}, unknown},
		{"files that it cannot write", map[string]string{include: all, dropIn: "[Service]\nProtectSystem=strict\n"}, unknown},
		{"files that it cannot write, by name", map[string]string{include: all, dropIn: "[Service]\nReadOnlyPaths=/var/log\n"}, unknown},
		{"files that nobody sees", map[string]string{include: all, dropIn: "[Service]\nTemporaryFileSystem=/var/log\n"}, unknown},
		{"no network", map[string]string{include: tls, dropIn: "[Service]\nPrivateNetwork=yes\n"}, unknown},
		{"what does no harm", map[string]string{include: tls, dropIn: "[Service]\nProtectSystem=full\nPrivateNetwork=no\nPrivateTmp=yes\n"}, good},
	} {
		v, f := collectOf[RsyslogRouting](t, rsyslogRoutingCollector{}, rsyslogHost(t, tt.changes), false)
		if got := routing(f, v); got != tt.want {
			t.Errorf("%s: %s\nwant %s\n%q", tt.name, got, tt.want, f.Skipped)
		}
		noHunter2(t, f)
	}
}

func TestRsyslogIsLoopback(t *testing.T) {
	t.Parallel()
	for _, target := range []string{"localhost", "LOCALHOST.", "localhost.localdomain", "x.localhost", "127.0.0.1", "127.1", "127.0.0.1%lo", "2130706433", "0x7f000001", "0177.0.0.1", "0x7f.1", "0.0.0.0", "0", "::1", "0:0::1", "::", "::ffff:127.0.0.2", "::ffff:7f00:1"} {
		if !rsyslogIsLoopback(target) {
			t.Errorf("%s is this host", target)
		}
	}
	for _, target := range []string{"logs.example", "192.0.2.1", "128.0.0.1", "3232235521", "0xc0.1", "127.example", "localhost.example", "2001:db8::1", "::2", "fe80::1%eth0", "1.2.3.4.5", "7f000001", ""} {
		if rsyslogIsLoopback(target) {
			t.Errorf("%s is another host", target)
		}
	}
}

func TestRsyslogRoutingStops(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	f, err := rsyslogRoutingCollector{}.Collect(ctx, hostfs.NewTestHost(rsyslogHost(t, nil), nil, false))
	if err != nil || !slices.Equal(f.Unknown, []string{"logged", "forwarding"}) {
		t.Errorf("%+v %v", f, err)
	}
}

// A configuration can hold passwords in many places. None gets into a fact or an error, whether rsyslogd takes the line or not.
func TestRsyslogRoutingHasNoSecrets(t *testing.T) {
	t.Parallel()
	lines := []string{
		"*.* :ommysql:hunter2,hunter2,hunter2,hunter2", "*.* >hunter2,hunter2,hunter2,hunter2;hunter2", "*.* @@hunter2.example:6514", "*.* @@hunter2 x:6514", "*.* @@logs.example:hunter2#;hunter2",
		"*.* @@logs.example;hunter2", "*.* /var/log/hunter2", "*.* /var/log/x;hunter2", "*.* ?hunter2", "*.* ^/usr/bin/x --token=hunter2", "*.* |/run/hunter2", "*.* hunter2", "*.* $hunter2", "hunter2.* /var/log/x", "auth.hunter2 /var/log/x",
		`action(type="omelasticsearch" server="hunter2" uid="u" pwd="hunter2")`, `action(type="hunter2")`, `action(type="omprog" binary="/bin/x --password hunter2")`, `action(type="omfwd" target="hunter2" port="hunter2" protocol="hunter2")`,
		`action(type="omfwd" target="hunter2" protocol="tcp" streamdriver="hunter2" streamdrivermode="hunter2" streamdriverauthmode="hunter2" streamdriverpermittedpeers="hunter2")`,
		`action(type="omfwd" target="hunter2" protocol="tcp" streamdriver="hunter2" streamdriver.authmode="hunter2")`, `action(type="omfile" file="/var/log/hunter2" fileowner="hunter2")`, `action(hunter2="hunter2")`, `action(type="omfile" file="hunter2`,
		`module(load="imuxsock" syssock.name="hunter2")`, `module(load="imjournal" ratelimit.burst="hunter2")`, "$SystemLogRateLimitBurst hunter2", `global(net.enableDNS="hunter2" privdrop.user.name="hunter2")`,
		`template(name="hunter2" type="subtree" subtree="hunter2")`, `module(load="hunter2" x="hunter2")`, `input(type="imtcp" port="hunter2" streamdriver.keyfile="hunter2")`, `global(defaultNetstreamDriver="hunter2" defaultnetstreamdriverkeyfile="hunter2")` + "\n*.* @@logs.example", "include(text=\"hunter2\")", "include(file=\"/hunter2\")",
		"$IncludeConfig /hunter2", "$IncludeConfig hunter2", "$DefaultNetstreamDriver hunter2\n$ActionSendStreamDriverMode hunter2\n$ActionSendStreamDriverAuthMode hunter2\n$ActionSendStreamDriver hunter2\n*.* @@hunter2", "$FileOwner hunter2", "$DefaultRuleset hunter2",
		"$RuleSet hunter2\n*.* @@hunter2", "$hunter2 hunter2", "$template hunter2,\"hunter2\"", "ruleset(name=\"hunter2\") { *.* @@hunter2\n}\ncall hunter2", "call hunter2", `if $msg contains "hunter2" then /var/log/hunter2`, `if $msg == 'hunter2`, `if hunter2("hunter2") == 1 then stop`,
		"set $!hunter2 = 'hunter2';", ":msg, contains, \"hunter2\" /var/log/hunter2", ":hunter2, hunter2, \"hunter2\" stop", "hunter2 hunter2 hunter2", "\"hunter2\"", "/* hunter2", "{ hunter2", "+hunter2\n", "template(name=\"hunter2\" type=\"hunter2\" string=\"%hunter2%\")\n*.* /var/log/x;hunter2",
		"hunter2" + strings.Repeat("x", rsyslogMaxLine), "*.* /var/log/x\\\nhunter2 \\",
	}
	for _, line := range lines {
		_, f := collectOf[RsyslogRouting](t, rsyslogRoutingCollector{}, rsyslogHost(t, map[string]string{"/etc/rsyslog.d/x.conf": line + "\n"}), false)
		noHunter2(t, f)
	}
}

func FuzzRsyslogRouting(f *testing.F) {
	for _, seed := range []string{
		"$DefaultNetstreamDriver gtls\n$ActionSendStreamDriverMode 1\n*.* @@logs.example:6514;RSYSLOG_ForwardFormat # x\n",
		"module(load=\"imjournal\")\nruleset(name=\"all\" queue.type=\"linkedlist\") { action(type=\"omfwd\" target=[\"a\", \"b\"] protocol=\"tcp\" streamdriver.mode=\"1\") }\nif not ($msg contains 'x' or prifilt(\"cron.!=info\")) then { call all } else stop\n",
		":msg, !contains, \"x\" ~\n& :omfile:/x\n$template t,\"%msg:::x%\\n\"\ntemplate(name=\"u\" type=\"list\") { property(name=\"msg\") constant(value=\"x\") }\n*.* ?t;u\nset $.x = [\"a\"] + -1;\n",
		":omfile:\n*.* -\n",
	} {
		f.Add([]byte(seed))
	}
	fuzzCollector(f, rsyslogRoutingCollector{}, rsyslogConf, "logs-time/rocky-9")
}
