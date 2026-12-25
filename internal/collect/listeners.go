package collect

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"path"
	"slices"
	"strconv"
	"strings"

	"github.com/with-developer/vmsctl/internal/hostfs"
)

// servicePort is a port that tells a service.
type servicePort struct {
	protocol string // "" for both
	port     int64
	service  string
	// names and programs are those by which the checks find the service in
	// Services.Started: such an entry makes this one needless.
	names, programs []string
}

// servicePorts are the ports of the services that should be off. Only a
// service that has the port for itself is here: rpcbind gives RPC services
// theirs, so none tells them.
var servicePorts = []servicePort{
	{"tcp", 21, "ftp", []string{"ftp", "ftpd", "vsftpd", "proftpd", "pure-ftpd"}, []string{"ftpd", "vsftpd", "proftpd", "pure-ftpd"}},
	{"tcp", 23, "telnet", []string{"telnet", "telnetd"}, []string{"telnetd"}},
	{"udp", 69, "tftp", []string{"tftp", "tftpd", "tftpd-hpa", "atftpd"}, []string{"tftpd", "atftpd"}},
	{"tcp", 79, "finger", []string{"finger", "fingerd", "cfingerd"}, []string{"fingerd", "cfingerd"}},
	{"", 161, "snmpd", []string{"snmpd"}, []string{"snmpd"}},
	{"tcp", 512, "rexec", []string{"rexec", "rexecd"}, []string{"rexecd"}},
	{"tcp", 513, "rlogin", []string{"rlogin", "rlogind"}, []string{"rlogind"}},
	{"tcp", 514, "rsh", []string{"rsh", "rshd"}, []string{"rshd"}},
	{"udp", 517, "talk", []string{"talk", "talkd"}, []string{"talkd"}},
	{"udp", 518, "ntalk", []string{"ntalk"}, []string{"ntalkd"}},
	{"", 7, "echo", []string{"echo"}, nil},
	{"", 9, "discard", []string{"discard"}, nil},
	{"", 13, "daytime", []string{"daytime"}, nil},
	{"", 19, "chargen", []string{"chargen"}, nil},
}

// logServers receive system logs over TCP, which use the port of rsh. They are
// known by name, or by path where only the path tells: the Ruby and the Java are
// those that the packages of Fluentd and Logstash bring for themselves.
var logServers = []string{
	"rsyslogd", "syslog-ng", "vector", "fluent-bit", "wazuh-remoted",
	"/opt/fluent/bin/ruby", "/opt/td-agent/bin/ruby", "/opt/td-agent/embedded/bin/ruby", "/usr/share/logstash/jdk/bin/java",
}

// containerPorts are the programs that have a port of the host for a container:
// those of Docker (dockerd without its userland proxy) and Podman, and what
// their rootless kinds use. What the container serves there is not known.
var containerPorts = []string{"docker-proxy", "dockerd", "conmon", "rootlessport", "rootlesskit", "slirp4netns", "pasta", "pasta.avx2", "passt", "passt.avx2"}

// superServers listen for the services that they start.
var superServers = []string{"systemd", "init", "inetd", "inetutils-inetd", "xinetd"}

// listeners adds to the started services those that nothing starts but that
// listen on their port: started by hand, by rc.local or by cron. On the loopback
// interface, where a program of any user's may have the port, a program that is
// seen has to be one of the service's own. One whose port is a container's has
// the kind "published", since nobody knows what the container serves.
func listeners(ctx context.Context, h *hostfs.Host, started []StartedService) ([]StartedService, error) {
	f, err := socketsCollector{}.Collect(ctx, h)
	if err != nil {
		return started, fmt.Errorf("services that listen without a unit are not seen: %w", err)
	}
	if slices.ContainsFunc(f.Skipped, func(s string) bool { return strings.HasSuffix(s, noIPv6Sockets) }) {
		return started, errors.New("services that listen without a unit are not seen: " + strings.Join(f.Skipped, "; "))
	}
	var sockets []Socket
	owners := map[string][]string{} // programs, by the inode of the socket
	for _, s := range f.Value.(*Sockets).Listening {
		if _, ok := portOf(s); ok {
			sockets = append(sockets, s)
			owners[s.inode] = nil
		}
	}
	if len(sockets) == 0 {
		return started, nil
	}
	socketOwners(ctx, h.FS, owners)
	// The order of the kernel's table changes; what is reported should not.
	slices.SortStableFunc(sockets, func(a, b Socket) int {
		return cmp.Or(loopbackLast(a, b), cmp.Compare(a.Port, b.Port), cmp.Compare(a.Protocol, b.Protocol), cmp.Compare(a.Address, b.Address))
	})
	for _, s := range sockets {
		p, _ := portOf(s)
		owned := owners[s.inode]
		// systemd or inetd, which can share the socket with the service.
		super := slices.IndexFunc(owned, func(o string) bool { return slices.Contains(superServers, path.Base(o)) })
		own := slices.IndexFunc(owned, func(o string) bool { return slices.Contains(p.programs, daemonName(o)) })
		service, program, kind := p.service, "", "listening"
		switch {
		case own >= 0:
			program = owned[own]
			service = daemonName(program)
		case slices.ContainsFunc(owned, func(o string) bool { // sshd can have any port
			return isRoots(h.FS, o, []string{"sshd"}) || p.service == "rsh" && isRoots(h.FS, o, logServers)
		}), s.Loopback && len(owned) > 0:
			continue
		case len(owned) > 0:
			program = owned[0]
			forContainer := func(o string) bool { return isRoots(h.FS, o, containerPorts) }
			if other := slices.IndexFunc(owned, func(o string) bool { return !slices.Contains(superServers, path.Base(o)) && !forContainer(o) }); other >= 0 {
				program = owned[other]
			} else if !slices.ContainsFunc(owned, func(o string) bool { return !forContainer(o) }) {
				kind = "published"
			}
		}
		name := fmt.Sprintf("%s port %d of %s", s.Protocol, s.Port, s.Address)
		if slices.ContainsFunc(started, func(o StartedService) bool {
			switch of := daemonName(o.Program); {
			case kind == "published", o.Kind == "published":
				return o.Kind == kind && o.Name == name // each address may be of another container
			case o.Kind == "listening": // on another address
				return o.Service == service && o.Program == program
			case own >= 0:
				// Of another server of the same kind this one is not a part.
				return service == o.Service || service == of || o.Program == "" && slices.Contains(p.names, o.Service) && !slices.Contains(p.programs, o.Service)
			default: // unless another program has the port
				return (len(owned) == 0 || super >= 0) && (slices.Contains(p.names, o.Service) || slices.Contains(p.programs, of))
			}
		}) {
			continue
		}
		file, _, _ := strings.Cut(s.Source, ":") // the line is another one at each scan
		started = append(started, StartedService{
			Service: service, Name: name, Kind: kind,
			Program: program, Source: file,
		})
	}
	return started, nil
}

func loopbackLast(a, b Socket) int {
	switch {
	case a.Loopback == b.Loopback:
		return 0
	case a.Loopback:
		return 1
	}
	return -1
}

// portOf returns the service that a socket's port tells, if it is one.
func portOf(s Socket) (servicePort, bool) {
	i := slices.IndexFunc(servicePorts, func(p servicePort) bool {
		return p.port == s.Port && (p.protocol == "" || p.protocol == s.Protocol)
	})
	if i < 0 {
		return servicePort{}, false
	}
	return servicePorts[i], true
}

// isRoots reports whether a program is in a list of names and paths, and a file
// of root's, so that no other user can take the name.
func isRoots(fsys hostfs.FS, program string, list []string) bool {
	if !slices.Contains(list, path.Base(program)) && !slices.Contains(list, program) {
		return false
	}
	fi, err := fsys.Stat(program)
	return err == nil && fi.UID == 0
}

// daemonName is the name of a program without the "in." of the servers of
// inetd: /usr/sbin/in.telnetd is telnetd.
func daemonName(program string) string {
	return strings.TrimPrefix(path.Base(program), "in.")
}

// socketOwners fills in the programs that have each socket, by inode, in the
// order of their process IDs as text. Only root sees those of all users.
func socketOwners(ctx context.Context, fsys hostfs.FS, owners map[string][]string) {
	processes, err := fsys.ReadDir("/proc")
	if err != nil {
		return
	}
	for _, p := range processes {
		if _, err := strconv.Atoi(path.Base(p.Path)); err != nil || ctx.Err() != nil {
			continue
		}
		files, err := fsys.ReadDir(path.Join(p.Path, "fd"))
		if err != nil {
			continue // of another user, or gone
		}
		for _, file := range files {
			target, err := fsys.ReadLink(file.Path)
			if err != nil {
				continue
			}
			inode := strings.TrimSuffix(strings.TrimPrefix(target, "socket:["), "]")
			if _, wanted := owners[inode]; !wanted {
				continue
			}
			if program, err := fsys.ReadLink(path.Join(p.Path, "exe")); err == nil {
				owners[inode] = append(owners[inode], strings.TrimSuffix(program, " (deleted)"))
			}
		}
	}
}
