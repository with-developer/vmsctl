package collect

import (
	"encoding/json"
	"io/fs"
	"testing"

	"github.com/with-developer/vmsctl/internal/hostfs"
)

// The same host gives the same facts every time, with their order and the reasons why something is not known, and the same checks. The hosts
// have more than one of what is kept in maps: parameters that the tools and ufw set differently, units, scripts, sockets. (See
// TestSameHostGivesTheSameResult for whole results.)
func TestSameHostGivesTheSameFacts(t *testing.T) {
	t.Parallel()
	const times = 10
	wildcards := "net.ipv4.conf.default.rp_filter = 1\nnet.ipv4.conf.*.rp_filter = 1\n-net.ipv4.conf.all.rp_filter\n" +
		"net.ipv4.conf.default.log_martians = 1\nnet.ipv4.conf.*.log_martians = 1\n-net.ipv4.conf.all.log_martians\n" +
		"net.ipv4.conf.default.accept_source_route = 0\nnet.ipv4.conf.*.accept_source_route = 0\n-net.ipv4.conf.all.accept_source_route\n"
	ufw := func(sysctlD, ufwFile string) *hostfs.MemFS {
		m := fixtureFS(t, "sysctl-ubuntu-24.04").AddFile("/etc/os-release", "ID=ubuntu\nVERSION_ID=24.04\n", 0o644, 0, 0).
			AddFile("/usr/lib/systemd/systemd", "", 0o755, 0, 0).AddSymlink("/usr/sbin/init", "../lib/systemd/systemd").
			AddSymlink("/etc/systemd/system/multi-user.target.wants/ufw.service", "/usr/lib/systemd/system/ufw.service").
			AddFile("/etc/ufw/ufw.conf", "ENABLED=yes\n", 0o644, 0, 0).AddFile("/etc/sysctl.d/60-net.conf", sysctlD, 0o644, 0, 0)
		if ufwFile != "" {
			m.AddFile("/etc/ufw/sysctl.conf", ufwFile, 0o644, 0, 0)
		}
		return m
	}
	mess := wildcards + "net.ipv4.conf.eth0.send_redirects = 1\nnet.ipv4.conf.eth1.send_redirects = 1\nnet.ipv4.conf.eth*.accept_redirects = 1\n" +
		"net.ipv4.ip_forward = 1\nnet.ipv4.conf.all.accept_redirects = 0\nnet.ipv4.tcp_syncookies = 1\nkernel.kptr_restrict = 1\n"
	conditions := ufw(mess, "")
	conditions.AddFile("/etc/systemd/system/ufw.service.d/a.conf", "[Unit]\nConditionPathExists=/a\nAssertPathExists=/b\n[Service]\nExecCondition=/c\n", 0o644, 0, 0)
	servers := listen(fixtureFS(t, "ubuntu-24.04"), "tcp 0.0.0.0:23 /usr/bin/docker-proxy", "tcp 0.0.0.0:21 /usr/bin/docker-proxy", "tcp 0.0.0.0:514 /usr/sbin/in.rshd",
		"udp 0.0.0.0:69 /opt/tftp", "tcp 192.0.2.1:23 /usr/sbin/telnetd")
	for _, name := range []string{"smbd", "nmbd", "vsftpd", "proftpd", "snmpd"} {
		enable(servers, name+".service", "[Service]\nExecStart=/usr/sbin/"+name+"\n")
		servers.AddFile("/etc/init.d/"+name, "#!/bin/sh\n/usr/sbin/"+name+"\n", 0o755, 0, 0).AddSymlink("/etc/rc2.d/S01"+name, "../init.d/"+name)
	}
	// Units that a script which cannot be read may provide, several for one server.
	unsure := fixtureFS(t, "ubuntu-24.04").AddFile("/etc/init.d/x", "", 0o755, 0, 0).AddSymlink("/etc/rc2.d/S01x", "../init.d/x").SetError("/etc/init.d/x", fs.ErrPermission).
		AddFile("/usr/lib/systemd/system/dbus.service", "[Service]\nExecStart=/usr/bin/dbus-daemon\n", 0o644, 0, 0)
	for _, name := range []string{"smbd", "nmbd", "samba", "smb", "vsftpd", "proftpd", "sshd", "ssh"} {
		unsure.AddSymlink(unitDir+"multi-user.target.wants/"+name+".service", "/etc/systemd/system/"+name+".service")
	}

	hosts := map[string]*hostfs.MemFS{
		"wildcards": hostfs.NewMemFS().AddFile("/etc/os-release", "ID=debian\nVERSION_ID=13\n", 0o644, 0, 0).AddFile("/etc/sysctl.d/60-net.conf", wildcards, 0o644, 0, 0),
		"ufw":       ufw(mess, ""),
		"ufw, another forwarding": ufw(mess, "net/ipv4/conf/all/forwarding=0\nnet/ipv4/tcp_syncookies=0\nnet/ipv4/conf/*/log_martians=0\nnet/ipv4/conf/all/rp_filter=0\nkernel/kptr_restrict=0\n").
			AddFile("/etc/sysctl.d/.a.conf", "kernel.dmesg_restrict = 0\nfs.suid_dumpable = 1\n", 0o644, 0, 0),
		"ufw, conditions": conditions,
		"servers":         servers,
		"unsure units":    unsure,
	}
	for _, name := range []string{"centos-7", "debian-12", "rocky-9", "ubuntu-24.04", "ubuntu-26.04", "sysctl-amazonlinux-2023", "sysctl-centos-7", "sysctl-debian-13", "sysctl-rocky-9", "sysctl-ubuntu-24.04"} {
		hosts[name] = fixtureFS(t, name)
	}
	for name, m := range hosts {
		for _, live := range []bool{false, true} {
			h, first := hostfs.NewTestHost(m, nil, live), map[string]string{}
			same := func(n int, what string, v any) {
				doc, err := json.Marshal(v)
				if err != nil {
					t.Fatal(err)
				}
				if n == 0 {
					first[what] = string(doc)
				} else if first[what] != string(doc) {
					t.Errorf("%s, live %v: %s:\n%s\n%s", name, live, what, first[what], doc)
					first[what] = string(doc)
				}
			}
			for n := range times {
				for _, c := range All() {
					f, err := c.Collect(t.Context(), h)
					if err != nil {
						same(n, c.Name()+" error", err.Error())
						continue
					}
					same(n, c.Name(), f)
				}
			}
			for n := range 5 {
				for id, c := range scanProfile(t, h, "essentials") {
					c.DurationMs = 0
					same(n, id, c)
				}
			}
		}
	}
}
