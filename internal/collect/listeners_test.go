package collect

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/with-developer/vmsctl/internal/engine"
	"github.com/with-developer/vmsctl/internal/hostfs"
)

// listen gives a live host one socket for each address, as "tcp 0.0.0.0:23
// /usr/sbin/in.telnetd": the programs that have it are processes from 100 on.
func listen(m *hostfs.MemFS, sockets ...string) *hostfs.MemFS {
	const header = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
	tables := map[string]string{"tcp": header, "udp": header}
	pid := 100
	for i, s := range sockets {
		f := strings.Fields(s)
		var a, b, c, d, port int
		if _, err := fmt.Sscanf(f[1], "%d.%d.%d.%d:%d", &a, &b, &c, &d, &port); err != nil {
			panic(err)
		}
		state := map[string]string{"tcp": stateListen, "udp": stateClose}[f[0]]
		tables[f[0]] += fmt.Sprintf("   %d: %02X%02X%02X%02X:%04X 00000000:0000 %s 00000000:00000000 00:00000000 00000000     0        0 %d 1 0\n", i, d, c, b, a, port, state, 9000+i)
		for _, program := range f[2:] {
			m.AddSymlink(fmt.Sprintf("/proc/%d/fd/3", pid), fmt.Sprintf("socket:[%d]", 9000+i)).
				AddSymlink(fmt.Sprintf("/proc/%d/fd/0", pid), "/dev/null").
				AddSymlink(fmt.Sprintf("/proc/%d/exe", pid), strings.ReplaceAll(program, "_", " "))
			pid++
		}
	}
	for name, text := range tables {
		m.AddFile("/proc/net/"+name, text, 0o444, 0, 0)
	}
	for _, program := range []string{
		"/usr/sbin/sshd", "/usr/sbin/rsyslogd", "/usr/bin/vector", "/opt/fluent-bit/bin/fluent-bit", "/opt/fluent/bin/ruby", "/usr/bin/ruby3.2",
		"/usr/share/logstash/jdk/bin/java", "/usr/lib/jvm/java-21-openjdk-arm64/bin/java", "/var/ossec/bin/wazuh-remoted",
		"/usr/bin/docker-proxy", "/usr/bin/dockerd", "/usr/bin/conmon", "/usr/bin/pasta", "/usr/sbin/in.rshd",
	} {
		m.AddFile(program, "", 0o755, 0, 0)
	}
	m.AddFile("/home/u/sshd", "", 0o755, 1000, 1000).AddFile("/home/u/docker-proxy", "", 0o755, 1000, 1000)
	return m.AddSymlink("/proc/self/ns/net", "net:[1]").AddSymlink("/proc/1/ns/net", "net:[1]")
}

func TestListeningServices(t *testing.T) {
	t.Parallel()
	inetd := func(line string) func(*hostfs.MemFS) {
		return func(m *hostfs.MemFS) { m.AddFile(inetdConf, line+"\n", 0o644, 0, 0) }
	}
	for name, tc := range map[string]struct {
		sockets string // separated by commas
		change  func(*hostfs.MemFS)
		want    string
	}{
		"nothing":                      {"tcp 0.0.0.0:22 /usr/sbin/sshd", nil, ""},
		"telnet":                       {"tcp 0.0.0.0:23 /usr/sbin/in.telnetd", nil, "telnetd /usr/sbin/in.telnetd tcp port 23 of 0.0.0.0"},
		"another program":              {"tcp 192.0.2.1:23 /usr/bin/busybox", nil, "telnet /usr/bin/busybox tcp port 23 of 192.0.2.1"},
		"an owner that is not seen":    {"tcp 0.0.0.0:23", nil, "telnet  tcp port 23 of 0.0.0.0"},
		"a deleted program":            {"tcp 0.0.0.0:23 /usr/sbin/telnetd_(deleted)", nil, "telnetd /usr/sbin/telnetd tcp port 23 of 0.0.0.0"},
		"a program and its child":      {"tcp 0.0.0.0:23 /usr/sbin/telnetd /bin/sh", nil, "telnetd /usr/sbin/telnetd tcp port 23 of 0.0.0.0"},
		"inetd shares the socket":      {"udp 0.0.0.0:69 /usr/sbin/inetd /opt/tftp", nil, "tftp /opt/tftp udp port 69 of 0.0.0.0"},
		"inetd's child has another ID": {"udp 0.0.0.0:69 /opt/tftp /usr/sbin/inetd", inetd("tftp dgram udp wait root /opt/tftp"), ""},
		"an init script": {"udp 0.0.0.0:69 /usr/sbin/in.tftpd", func(m *hostfs.MemFS) {
			m.AddFile("/etc/init.d/tftpd-hpa", "", 0o755, 0, 0).AddSymlink("/etc/rc2.d/S01tftpd-hpa", "../init.d/tftpd-hpa")
		}, ""},
		"an init script of another server": {"tcp 0.0.0.0:21 /usr/sbin/proftpd", func(m *hostfs.MemFS) {
			m.AddFile("/etc/init.d/vsftpd", "", 0o755, 0, 0).AddSymlink("/etc/rc2.d/S01vsftpd", "../init.d/vsftpd")
		}, "proftpd /usr/sbin/proftpd tcp port 21 of 0.0.0.0"},
		"loopback first":        {"tcp 127.0.0.1:23 /usr/sbin/telnetd,tcp 192.0.2.1:23 /usr/sbin/telnetd", nil, "telnetd /usr/sbin/telnetd tcp port 23 of 192.0.2.1"},
		"two addresses":         {"tcp 192.0.2.1:23,tcp 192.0.2.2:23", nil, "telnet  tcp port 23 of 192.0.2.1"},
		"loopback, any program": {"tcp 127.0.0.1:23 /usr/bin/python3", nil, ""},
		"loopback, not seen":    {"tcp 127.0.0.1:23", nil, "telnet  tcp port 23 of 127.0.0.1"},
		"loopback, the service": {"tcp 127.0.0.1:23 /usr/sbin/in.telnetd", nil, "telnetd /usr/sbin/in.telnetd tcp port 23 of 127.0.0.1"},
		"a log server":          {"tcp 0.0.0.0:514 /usr/sbin/rsyslogd", nil, ""},
		// The programs that had the port when the packages ran on Ubuntu 24.04.
		"other log servers": {"tcp 192.0.2.1:514 /usr/bin/vector,tcp 192.0.2.2:514 /opt/fluent-bit/bin/fluent-bit,tcp 192.0.2.3:514 /opt/fluent/bin/ruby /opt/fluent/bin/ruby," +
			"tcp 192.0.2.4:514 /usr/share/logstash/jdk/bin/java,tcp 192.0.2.5:514 /var/ossec/bin/wazuh-remoted", nil, ""},
		"a log server on another port":  {"tcp 0.0.0.0:23 /opt/fluent/bin/ruby", nil, "telnet /opt/fluent/bin/ruby tcp port 23 of 0.0.0.0"},
		"any Ruby":                      {"tcp 0.0.0.0:514 /usr/bin/ruby3.2", nil, "rsh /usr/bin/ruby3.2 tcp port 514 of 0.0.0.0"},
		"any Java":                      {"tcp 0.0.0.0:514 /usr/lib/jvm/java-21-openjdk-arm64/bin/java", nil, "rsh /usr/lib/jvm/java-21-openjdk-arm64/bin/java tcp port 514 of 0.0.0.0"},
		"rsh next to a log server":      {"tcp 192.0.2.1:514 /usr/bin/vector,tcp 192.0.2.2:514 /usr/sbin/in.rshd", nil, "rshd /usr/sbin/in.rshd tcp port 514 of 192.0.2.2"},
		"rsh":                           {"tcp 0.0.0.0:514 /usr/sbin/in.rshd", nil, "rshd /usr/sbin/in.rshd tcp port 514 of 0.0.0.0"},
		"syslog over UDP":               {"udp 0.0.0.0:514", nil, ""},
		"sshd on the port of telnet":    {"tcp 0.0.0.0:23 /usr/sbin/sshd /usr/sbin/sshd", nil, ""},
		"inetd has the service":         {"tcp 0.0.0.0:23 /usr/sbin/inetd", inetd("telnet stream tcp nowait root /usr/sbin/tcpd /usr/sbin/in.telnetd"), ""},
		"inetd has another service":     {"tcp 0.0.0.0:23 /usr/sbin/inetd", inetd("ftp stream tcp nowait root /usr/sbin/in.ftpd"), "telnet /usr/sbin/inetd tcp port 23 of 0.0.0.0"},
		"another FTP server is started": {"tcp 0.0.0.0:21 /usr/sbin/proftpd", inetd("ftp stream tcp nowait root /usr/sbin/vsftpd"), "proftpd /usr/sbin/proftpd tcp port 21 of 0.0.0.0"},
		"another program than the unit's": {"tcp 0.0.0.0:21 /usr/bin/python3,tcp 192.0.2.1:21 /usr/bin/python3", func(m *hostfs.MemFS) {
			enable(m, "vsftpd.service", "[Service]\nExecStart=/usr/sbin/vsftpd\n")
		}, "ftp /usr/bin/python3 tcp port 21 of 0.0.0.0"},
		"a unit that is a client": {"tcp 0.0.0.0:23", func(m *hostfs.MemFS) {
			enable(m, "poll.service", "[Service]\nExecStart=/usr/bin/telnet a 25\n")
		}, "telnet  tcp port 23 of 0.0.0.0"},
		"a unit that runs echo": {"udp 0.0.0.0:7 /usr/bin/socat", func(m *hostfs.MemFS) {
			enable(m, "hello.service", "[Service]\nExecStart=/bin/echo hello\n")
		}, "echo /usr/bin/socat udp port 7 of 0.0.0.0"},
		"a user's program called sshd": {"tcp 0.0.0.0:23 /home/u/sshd", nil, "telnet /home/u/sshd tcp port 23 of 0.0.0.0"},
		"a unit that is called login": {"tcp 0.0.0.0:513 /usr/sbin/in.rlogind", func(m *hostfs.MemFS) {
			enable(m, "login.service", "[Service]\nExecStart=/opt/banner\n")
		}, "rlogind /usr/sbin/in.rlogind tcp port 513 of 0.0.0.0"},
	} {
		m := listen(hostfs.NewMemFS(), strings.Split(tc.sockets, ",")...)
		if tc.change != nil {
			tc.change(m)
		}
		f := servicesCollect(t, hostfs.NewTestHost(m, nil, true))
		var got []string
		for _, s := range f.Value.(*Services).Started {
			if s.Kind == "listening" {
				got = append(got, s.Service+" "+s.Program+" "+s.Name)
			}
		}
		if strings.Join(got, ", ") != tc.want || len(f.Partial) != 0 {
			t.Errorf("%s: %q, want %q (partial %v)", name, got, tc.want, f.Partial)
		}
	}
	// The port of a container is told apart, unless another program has it too.
	for sockets, want := range map[string]string{
		"udp 0.0.0.0:161 /usr/bin/docker-proxy,tcp 192.0.2.1:514 /usr/bin/docker-proxy,tcp 192.0.2.2:514 /usr/bin/docker-proxy": "published snmpd, published rsh, published rsh; snmpd rsh",
		"tcp 0.0.0.0:23 /usr/bin/dockerd":                                                         "published telnet; telnet",
		"tcp 0.0.0.0:23 /usr/bin/conmon":                                                          "published telnet; telnet",
		"tcp 0.0.0.0:23 /usr/bin/pasta,tcp 192.0.2.1:23 /usr/sbin/in.telnetd":                     "published telnet, listening telnetd; telnet",
		"tcp 0.0.0.0:514 /usr/bin/docker-proxy /usr/sbin/in.rshd":                                 "listening rshd; ",
		"tcp 0.0.0.0:514 /usr/bin/docker-proxy /bin/sh":                                           "listening rsh; ",
		"tcp 192.0.2.1:514 /usr/bin/docker-proxy,tcp 192.0.2.2:514 /usr/bin/docker-proxy /bin/sh": "published rsh, listening rsh; rsh",
		"tcp 0.0.0.0:514 /home/u/docker-proxy":                                                    "listening rsh; ",
		"tcp 0.0.0.0:514 /opt/gone/docker-proxy":                                                  "listening rsh; ",
		"tcp 0.0.0.0:514":                                                                         "listening rsh; ",
		"tcp 127.0.0.1:514 /usr/bin/docker-proxy":                                                 "; ",
	} {
		s := servicesCollect(t, hostfs.NewTestHost(listen(hostfs.NewMemFS(), strings.Split(sockets, ",")...), nil, true)).Value.(*Services)
		var got []string
		for _, o := range s.Started {
			got = append(got, o.Kind+" "+o.Service)
		}
		if got := strings.Join(got, ", ") + "; " + strings.Join(s.Published, " "); got != want {
			t.Errorf("%s: %q, want %q", sockets, got, want)
		}
	}
	// An image or a mounted root has no sockets of its own.
	if f := servicesCollect(t, hostfs.NewTestHost(listen(hostfs.NewMemFS(), "tcp 0.0.0.0:23"), nil, false)); len(f.Value.(*Services).Started) != 0 || len(f.Partial) != 0 {
		t.Errorf("not live: %+v", f)
	}
}

// The checks of a service that is off, on a host where it only listens.
func TestListeningServicesFailTheirChecks(t *testing.T) {
	t.Parallel()
	const kisa = "kisa-2026"
	off := []string{
		"services.no-telnet", "services.no-finger", "services.no-tftp-talk", "services.no-r-services", "services.no-snmp", "services.no-dos-prone",
		"services.review-ftp-server", "services.review-ftp-other", "services.review-anonymous-sharing", "services.review-remote-root-login", "services.review-snmp-agent",
		"services.review-published-ports",
	}
	for _, tc := range []struct {
		socket, want string // the checks that are not PASS or NOT_APPLICABLE
	}{
		{"tcp 0.0.0.0:22", ""},
		{"tcp 0.0.0.0:23", "no-telnet FAIL, review-remote-root-login MANUAL"},
		{"tcp 0.0.0.0:23 /usr/sbin/in.telnetd", "no-telnet FAIL, review-remote-root-login MANUAL"},
		{"tcp 0.0.0.0:79", "no-finger FAIL"},
		{"tcp 0.0.0.0:79 /usr/sbin/cfingerd", "no-finger FAIL"},
		{"udp 0.0.0.0:69", "no-tftp-talk FAIL"},
		{"udp 0.0.0.0:69 /usr/sbin/atftpd", "no-tftp-talk FAIL"},
		{"udp 0.0.0.0:517", "no-tftp-talk FAIL"},
		{"udp 0.0.0.0:518 /usr/sbin/in.ntalkd", "no-tftp-talk FAIL"},
		{"tcp 0.0.0.0:512", "no-r-services FAIL"},
		{"tcp 0.0.0.0:512 /usr/sbin/in.rexecd", "no-r-services FAIL"},
		{"tcp 0.0.0.0:513", "no-r-services FAIL, review-remote-root-login MANUAL"},
		{"tcp 0.0.0.0:513 /usr/sbin/in.rlogind", "no-r-services FAIL, review-remote-root-login MANUAL"},
		{"tcp 0.0.0.0:514", "no-r-services FAIL"},
		{"tcp 0.0.0.0:514 /usr/sbin/in.rshd", "no-r-services FAIL"},
		{"tcp 0.0.0.0:514 /usr/bin/vector", ""},
		{"tcp 0.0.0.0:514 /usr/bin/docker-proxy", "review-published-ports MANUAL"},
		{"tcp 0.0.0.0:513 /usr/bin/docker-proxy", "review-remote-root-login MANUAL, review-published-ports MANUAL"},
		{"udp 0.0.0.0:161 /usr/bin/docker-proxy", "review-snmp-agent MANUAL, review-published-ports MANUAL"},
		{"udp 0.0.0.0:161", "no-snmp FAIL, review-snmp-agent MANUAL"},
		{"udp 0.0.0.0:161 /usr/sbin/snmpd", "no-snmp FAIL, review-snmp-agent MANUAL"},
		{"udp 0.0.0.0:19", "no-dos-prone FAIL"},
		{"tcp 0.0.0.0:7", "no-dos-prone FAIL"},
		{"tcp 0.0.0.0:21", "review-ftp-server MANUAL, review-ftp-other MANUAL, review-anonymous-sharing MANUAL"},
		{"tcp 0.0.0.0:21 /usr/sbin/pure-ftpd", "review-ftp-server MANUAL, review-ftp-other MANUAL, review-anonymous-sharing MANUAL"},
		{"tcp 0.0.0.0:21 /usr/sbin/vsftpd", "review-ftp-server MANUAL, review-ftp-other MANUAL, review-anonymous-sharing MANUAL"},
	} {
		checks := scanProfile(t, hostfs.NewTestHost(listen(hostfs.NewMemFS(), tc.socket), nil, true), kisa)
		var got []string
		for _, id := range off {
			c, ok := checks[id]
			if !ok {
				t.Fatalf("%s is not in %s", id, kisa)
			}
			if c.Status != engine.StatusPass && c.Status != engine.StatusNotApplicable {
				got = append(got, strings.TrimPrefix(id, "services.")+" "+string(c.Status))
			}
		}
		if strings.Join(got, ", ") != tc.want {
			t.Errorf("%s: %q, want %q", tc.socket, got, tc.want)
		}
	}
	noIPv6 := listen(hostfs.NewMemFS(), "tcp 0.0.0.0:22").AddFile("/proc/net/if_inet6", "", 0o444, 0, 0)
	if c := scanProfile(t, hostfs.NewTestHost(noIPv6, nil, true), kisa)["services.no-telnet"]; c.Status != engine.StatusError || !strings.Contains(c.Reason, "tcp6: missing") {
		t.Errorf("no IPv6 sockets: %s %s", c.Status, c.Reason)
	}
	// Without the sockets, nothing says that telnet is off.
	other := listen(hostfs.NewMemFS(), "tcp 0.0.0.0:22").AddSymlink("/proc/self/ns/net", "net:[2]")
	if c := scanProfile(t, hostfs.NewTestHost(other, nil, true), kisa)["services.no-telnet"]; c.Status != engine.StatusError || !strings.Contains(c.Reason, "network namespace") {
		t.Errorf("another network namespace: %s %s", c.Status, c.Reason)
	}
}

// With which options a server runs that nothing starts is not known: its
// configuration file cannot pass for it.
func TestListeningServersAreNotKnown(t *testing.T) {
	t.Parallel()
	host := func(sockets ...string) *hostfs.Host {
		m := listen(hostfs.NewMemFS(), sockets...).
			AddFile("/usr/sbin/snmpd", "a", 0o755, 0, 0).AddFile("/usr/sbin/vsftpd", "b", 0o755, 0, 0).
			AddFile("/etc/snmp/snmpd.conf", "rouser alice\n", 0o600, 0, 0).AddFile("/etc/vsftpd.conf", "anonymous_enable=NO\n", 0o600, 0, 0)
		return hostfs.NewTestHost(m, nil, true)
	}
	if _, f := snmpFacts(t, host()); len(f.Partial) != 0 {
		t.Errorf("snmpd that does not run: partial %v, %v", f.Partial, f.Skipped)
	}
	s, f := snmpFacts(t, host("udp 0.0.0.0:161 /usr/sbin/snmpd"))
	if !s.Present || !slices.Contains(f.Partial, "communities") || !strings.Contains(strings.Join(f.Skipped, "\n"), "an SNMP agent listens (udp port 161 of 0.0.0.0) but no unit") {
		t.Errorf("snmpd: partial %v, %v", f.Partial, f.Skipped)
	}
	for _, socket := range []string{"udp 0.0.0.0:161", "udp 0.0.0.0:161 /usr/bin/docker-proxy", "udp 0.0.0.0:161 /usr/bin/busybox"} {
		if _, f := snmpFacts(t, host(socket)); !slices.Contains(f.Partial, "communities") {
			t.Errorf("%s: partial %v, %v", socket, f.Partial, f.Skipped)
		}
	}
	if _, f := ftpFacts(t, host("tcp 0.0.0.0:21 /usr/sbin/vsftpd")); !slices.Contains(f.Unknown, "settings.anonymous_enable") {
		t.Errorf("vsftpd: unknown %v, %v", f.Unknown, f.Skipped)
	}
}
