package collect

import (
	"context"
	"path"
	"reflect"
	"slices"
	"strings"

	"github.com/with-developer/vmsctl/internal/engine"
	"github.com/with-developer/vmsctl/internal/hostfs"
)

// OtherSSH are the `other_ssh` facts: the SSH servers besides OpenSSH, whose
// configuration vmsctl does not read. They are apart from the `sshd` facts, so
// that a configuration of OpenSSH that cannot be read does not hide them.
type OtherSSH struct {
	// Servers are those that the target starts, such as dropbear and tinysshd:
	// by a systemd unit, an init script, /etc/inittab, inetd or xinetd. One that is only
	// installed is not here. On a live target without OpenSSH and without one
	// of these, it has whatever listens on TCP port 22; a server that is
	// started in another way and listens on another port is not seen.
	Servers []SSHServer `json:"servers"`
}

// SSHServer is one way the target starts an SSH server.
type SSHServer struct {
	// Server is the program, such as dropbear, or "an unknown server" for a
	// port that somebody listens on.
	Server string `json:"server"`
	// Name is the unit, script, inetd or xinetd service, or port.
	Name   string `json:"name"`
	Source string `json:"source"`
}

// otherSSHDaemons are the servers, with the services that distributions start
// them by when these have another name.
var otherSSHDaemons = []daemon[struct{}]{
	{name: "dropbear"},
	{name: "tinysshd", services: []string{"tinyssh"}},
	{name: "tinysshnoneauthd"},
	{name: "lshd", services: []string{"lsh-server"}},
	{name: "wolfsshd"},
	{name: "sshd2"},
	{name: "ssh-server-g3"}, // Tectia
}

type otherSSHCollector struct{}

func (otherSSHCollector) Name() string          { return "other_ssh" }
func (otherSSHCollector) Version() int          { return 1 }
func (otherSSHCollector) Access() engine.Access { return engine.AccessFilesystem }
func (otherSSHCollector) Type() reflect.Type    { return reflect.TypeFor[OtherSSH]() }

func (otherSSHCollector) Collect(ctx context.Context, h *hostfs.Host) (engine.Facts, error) {
	o := &OtherSSH{Servers: []SSHServer{}}
	s := sshdDaemon.starts(ctx, h)
	problems := slices.Clone(s.unread)
	for name, why := range s.unsure {
		if slices.ContainsFunc(otherSSHDaemons, func(d daemon[struct{}]) bool { return d.named(name) }) {
			problems = append(problems, why)
		}
	}
	seen := map[string]bool{}
	activated := map[string]bool{} // the names of the services that sockets start
	for _, l := range s.initLines {
		c := l.command(s.units)
		for _, d := range otherSSHDaemons {
			if d.program(h.FS, c.program) != "" || d.mentionedIn(h.FS, c) || s.runs[l.source].runs(d.name) {
				o.Servers = append(o.Servers, SSHServer{Server: d.name, Name: d.name, Source: l.source})
			}
		}
	}
	for _, st := range s.services.Started {
		if st.Kind == "inittab" || seen[st.Name] && (st.Kind == "sysv" || st.Kind == "openrc") { // it starts several servers
			continue
		}
		service := s.units.service(st.Name)
		if st.Kind == "unit" || st.Kind == "active" {
			problems = slices.Concat(problems, s.units.load(st.Name).problems, s.units.load(service).problems)
			// An active unit is most often an enabled one, or a connection to
			// a socket, whose name has the address of the client.
			if seen[st.Name] || st.Kind == "active" && activated[st.Service] || s.masked(service) {
				continue
			}
		}
		if st.Kind == "openrc" {
			if _, err := h.FS.ReadFile(s.openrc[st.Name].script); err != nil && !hostfs.IsMissing(err) {
				problems = append(problems, "which program the service "+st.Name+" starts is not known: "+err.Error())
			}
		}
		i := slices.IndexFunc(otherSSHDaemons, func(d daemon[struct{}]) bool { return d.startedBy(s, st) })
		if i < 0 {
			continue
		}
		seen[st.Name] = true
		if service != st.Name {
			activated[serviceName(service)] = true
		}
		if server := (SSHServer{Server: otherSSHDaemons[i].name, Name: st.Name, Source: st.Source}); !slices.Contains(o.Servers, server) {
			o.Servers = append(o.Servers, server) // an entry of inetd is there with each program that it runs
		}
	}
	if len(o.Servers) == 0 && h.Live && !s.found && !slices.ContainsFunc(sshdPrograms, func(p string) bool { return isFile(h.FS, p) }) {
		f, err := socketsCollector{}.Collect(ctx, h)
		if err != nil {
			problems = append(problems, err.Error())
		} else {
			problems = append(problems, f.Skipped...)
			for _, socket := range f.Value.(*Sockets).Listening {
				if socket.Protocol == "tcp" && socket.Port == 22 && !socket.Loopback {
					// Not the line, which changes with the other sockets.
					table, _, _ := strings.Cut(socket.Source, ":")
					o.Servers = append(o.Servers, SSHServer{Server: "an unknown server", Name: "port 22", Source: table})
					break
				}
			}
		}
	}
	f := engine.Facts{Value: o, Complete: true}
	if len(o.Servers) == 0 && len(problems) > 0 {
		// Another server can hide; one that was found is enough to ask for a review.
		slices.Sort(problems)
		f.Unknown, f.Skipped = []string{"servers"}, slices.Compact(problems)
	}
	return f, nil
}

// startedBy reports whether a service starts this daemon.
func (d *daemon[O]) startedBy(s *daemonStarts[sshdOptions], st StartedService) bool {
	fsys := s.units.fsys
	named := st.Service == d.name || slices.Contains(d.services, st.Service)
	switch st.Kind {
	case "unit", "active":
		return named || slices.ContainsFunc(s.units.runsOf(s.units.service(st.Name)), func(of *daemonRuns) bool { return of.runs(d.name) }) || slices.ContainsFunc(s.units.commands(s.units.service(st.Name)), func(c startCommand) bool {
			multi := path.Base(c.program) == d.name+"multi" && len(c.args) > 0 && path.Base(c.args[0].text) == d.name
			return multi || d.program(fsys, c.program) != "" || d.mentionedIn(fsys, c)
		})
	case "sysv":
		return named || s.runs[initScript(fsys, st.Service)].starts(d.name)
	case "openrc":
		text, _ := fsys.ReadFile(s.openrc[st.Name].script)
		return named || d.program(fsys, st.Program) != "" || d.namedIn(fsys, text) || s.runs[s.openrc[st.Name].script].starts(d.name)
	}
	return named || d.program(fsys, st.Program) != ""
}
