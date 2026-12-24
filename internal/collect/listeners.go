package collect

import (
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

// otherServers are programs that have one of these ports for something else:
// system logs over TCP use the port of rsh, and sshd can have any.
var otherServers = []string{"rsyslogd", "syslog-ng", "sshd"}

// superServers listen for the services that they start.
var superServers = []string{"systemd", "init", "inetd", "inetutils-inetd", "xinetd"}

// listeners adds to the started services those that nothing starts but that
// listen on their port: started by hand, by rc.local or by cron. On the loopback
// interface, where a program of any user's may have the port, the program has to
// be one of the service's own.
func listeners(ctx context.Context, h *hostfs.Host, started []StartedService) ([]StartedService, error) {
	f, err := socketsCollector{}.Collect(ctx, h)
	if err != nil {
		return started, fmt.Errorf("services that listen without a unit are not seen: %w", err)
	}
	if slices.ContainsFunc(f.Skipped, func(s string) bool { return strings.HasSuffix(s, noIPv6Sockets) }) {
		return started, errors.New("services that listen without a unit are not seen: " + strings.Join(f.Skipped, "; "))
	}
	var sockets []Socket
	var ports []servicePort         // of each socket
	owners := map[string][]string{} // programs, by the inode of the socket
	for _, s := range f.Value.(*Sockets).Listening {
		i := slices.IndexFunc(servicePorts, func(p servicePort) bool {
			return p.port == s.Port && (p.protocol == "" || p.protocol == s.Protocol)
		})
		if i >= 0 {
			sockets, ports = append(sockets, s), append(ports, servicePorts[i])
			owners[s.inode] = nil
		}
	}
	if len(sockets) == 0 {
		return started, nil
	}
	socketOwners(ctx, h.FS, owners)
	for i, s := range sockets {
		p, owned := ports[i], owners[s.inode]
		program := ""
		own := slices.IndexFunc(owned, func(o string) bool { return slices.Contains(p.programs, daemonName(o)) })
		switch {
		case own >= 0:
			program = owned[own]
			p.service, p.names, p.programs = daemonName(program), []string{daemonName(program)}, []string{daemonName(program)}
		case s.Loopback || slices.ContainsFunc(owned, func(o string) bool { return otherServer(h.FS, o) }):
			continue
		case len(owned) > 0:
			program = owned[len(owned)-1] // systemd or inetd, which can share it with the service, comes first
		}
		// It is the service that something starts, unless another program
		// has the port.
		same := own >= 0 || program == "" || slices.Contains(superServers, path.Base(program))
		if slices.ContainsFunc(started, func(o StartedService) bool {
			if o.Kind == "listening" { // on another address
				return o.Service == p.service && o.Program == program
			}
			return same && (slices.Contains(p.names, o.Service) || slices.Contains(p.programs, daemonName(o.Program)))
		}) {
			continue
		}
		file, _, _ := strings.Cut(s.Source, ":") // the line is another one at each scan
		started = append(started, StartedService{
			Service: p.service, Name: fmt.Sprintf("%s port %d of %s", s.Protocol, s.Port, s.Address), Kind: "listening",
			Program: program, Source: file,
		})
	}
	return started, nil
}

// otherServer reports whether a program is one of otherServers: by its name, and
// a file of root's, so that no other user can take the name.
func otherServer(fsys hostfs.FS, program string) bool {
	if !slices.Contains(otherServers, path.Base(program)) {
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
