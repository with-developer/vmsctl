package collect

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"path"
	"reflect"
	"slices"
	"strconv"
	"strings"

	"github.com/with-developer/vmsctl/internal/engine"
	"github.com/with-developer/vmsctl/internal/hostfs"
)

// Services are the `services` facts: which services are set up to start,
// read from the files that decide it (unit files and their links, SysV init
// links, the runlevels of OpenRC, /etc/inittab, inetd and xinetd configuration),
// so they are the same under --root; and, on a live target, which systemd units are active,
// which services OpenRC has started, and which services listen without any of
// these.
//
// Known gaps: units started only through Wants= or Requires= in other unit
// files or drop-ins, and units that presets enable on a golden image's first
// boot, do not show as enabled. On a live target, Active shows them if they run.
type Services struct {
	// Systemd is true when the target has systemd unit directories.
	Systemd bool `json:"systemd"`
	// BySystemd is true when systemd is what starts the target: its init is
	// systemd, or it has none. Packages leave unit files on a system with
	// another init too.
	BySystemd bool `json:"by_systemd"`
	// Active maps each unit systemd reports as active (or activating,
	// reloading, ...) to its sub-state, such as "running", "listening" or
	// "exited", on a live target. It is empty under --root and when systemd
	// is not running; when systemd runs but cannot be asked, it is unknown.
	// A unit that has exited because the program of its init script is gone,
	// as after "apt remove", is not in it.
	Active map[string]string `json:"active"`
	// Inactive maps each unit of Units that is enabled and not masked, and that systemd does not have active on a live target, to
	// its sub-state: "dead" when it was stopped or never started, "failed", or "auto-restart" (a service that starts and ends again
	// and again, which is in Active too). "condition" is one that systemd does not start in a container, as it has a condition for
	// that (ConditionVirtualization or ConditionCapability=CAP_SYS_TIME). A oneshot unit that is done is "dead" too, so
	// this says nothing by itself. A unit that waits for its turn to start, as while the target boots, is not in it. It is empty
	// when Active is, and unknown with it.
	Inactive map[string]string `json:"inactive"`
	// InContainer is true on a live target where systemd runs in a container (LXC, systemd-nspawn, Podman, Docker, WSL): the clock and
	// the kernel are those of its host.
	InContainer bool `json:"in_container"`
	// Units maps a systemd unit name (ssh.service, telnet.socket,
	// getty@tty1.service) to how it is set up. Every unit with a file is
	// listed. So is one with only an enabling link when it is not known that
	// no unit directory has its file, or when systemd makes the unit from an
	// init script. It is partial when such a script cannot be read.
	Units map[string]Unit `json:"units"`
	// SysV maps an /etc/init.d script to whether a boot runlevel starts it.
	// systemd runs such scripts too, unless a unit of the same name exists.
	SysV map[string]SysVScript `json:"sysv"`
	// Inetd lists the services /etc/inetd.conf starts (commented-out lines
	// are not services).
	Inetd []InetdService `json:"inetd"`
	// Xinetd lists the services of /etc/xinetd.conf and /etc/xinetd.d,
	// enabled or not.
	Xinetd []XinetdService `json:"xinetd"`
	// Started lists everything above that starts a service: enabled units
	// that are not masked, active units (live), enabled SysV scripts (with
	// systemd, those without a unit of the same name), the services of the boot runlevels of OpenRC, those that
	// these need or want, and those that it has started (live), the programs that the lines of /etc/inittab start at
	// boot (not those of OpenRC, and no getty), inetd lines and enabled xinetd services.
	// Checks for a service match it by name or program. On a live target it
	// also lists the services that nothing above starts but that listen on their
	// port (kind "listening": FTP, telnet, TFTP, finger, SNMP, the r-services,
	// talk, echo, discard, daytime and chargen), whatever program has the port;
	// only sshd and some log servers (rsyslogd, syslog-ng, Vector, Fluent Bit, Fluentd, Logstash,
	// Wazuh) are known to be another service. The kind is "published" when Docker or Podman
	// has the port for a container, which may serve anything there. On the
	// loopback interface a program that is seen has to be the service's own. It is partial
	// when the active units or the sockets are unknown, when an init script that may be the
	// one of an enabled unit without a file cannot be read, when a command of a
	// unit or of /etc/inittab runs a program that cannot be told, as "sh -c" with a
	// variable that only the running service has, when a script runs a program that cannot be told and
	// that may be snmpd or vsftpd because the script names it, and when it cannot be told which
	// services another one of OpenRC needs while one that is not started has a
	// server that a check asks for.
	Started []StartedService `json:"started"`
	// Published are the services in Started that have the kind "published", by
	// name, each once. When the sockets are unknown it is empty, and Started partial.
	Published []string `json:"published"`
}

// StartedService is one way a service is started.
type StartedService struct {
	// Service is the service's name without unit type or instance:
	// "telnet" for telnet.socket, telnet@.service or an inetd telnet line, also
	// one with an address (127.0.0.1:telnet). "rstatd" for one of rstatd/2-5.
	Service string `json:"service"`
	// Name is the unit, script or inetd/xinetd service name, or for a line of
	// /etc/inittab the name of the program.
	// A listening one has its port and address, "tcp port 23 of 0.0.0.0".
	Name string `json:"name"`
	Kind string `json:"kind"` // unit, active, sysv, openrc, inittab, inetd, xinetd, listening or published
	// Program is the path of the program it runs, when known: behind tcpd the
	// one that tcpd runs. A unit, an inetd or xinetd entry or an
	// init script that also runs a server that a check wants off, or one whose
	// configuration is read (sshd, snmpd, vsftpd, named, smbd), itself or
	// through a shell, a script or another program, is there with that one
	// too. Which program has a port is known to root only.
	Program string `json:"program"`
	// Source is the file that says so: for a service that another one of OpenRC
	// needs or wants, the script or the settings of that one.
	Source string `json:"source"`
}

// Unit is how one systemd unit is set up.
type Unit struct {
	// Enabled is true when a .wants or .requires directory links to the
	// unit, so it starts with the unit that wants it (at boot, for the
	// usual targets). It is false when there is nothing to start: the
	// unit file is gone, as after "apt remove", which leaves the link, or no unit
	// directory has the name of the link, wherever it leads (systemd 249 and
	// later), or the unit runs only an init script that ends because its
	// program is gone.
	Enabled bool `json:"enabled"`
	// Masked is true when the unit is linked to /dev/null or empty: it
	// cannot start, enabled or not.
	Masked bool `json:"masked"`
	// File is the unit file systemd loads (a template's for an instance),
	// "" when there is none.
	File string `json:"file"`
	// AliasOf names the unit this name is an alias of, if it is one: a link to a file of another name in a unit directory. A link to a file
	// elsewhere (systemctl link) is a unit of its own, except in Enterprise Linux 7.
	AliasOf string `json:"alias_of"`
	// Exec is the program of a service's first ExecStart= line, from its unit
	// file and its drop-ins, so a renamed or changed unit is still recognized.
	Exec string `json:"exec"`
	// Source is the link that enables the unit, else its file.
	Source string `json:"source"`
}

// SysVScript is one /etc/init.d script.
type SysVScript struct {
	// Enabled is true when an S link in /etc/rc[2-5S].d (or /etc/rc.d/rc[2-5].d)
	// starts it, or with OpenRC (Alpine, Gentoo) a runlevel in /etc/runlevels.
	// It is false for what a removed package leaves: a script that nobody may
	// run, or that ends because its program is gone.
	// A service that OpenRC starts only because another one needs or wants it is
	// in Started.
	Enabled bool   `json:"enabled"`
	Source  string `json:"source"`
}

// InetdService is one active entry of /etc/inetd.conf or /etc/inetd.d: a line,
// with those that continue it.
type InetdService struct {
	Name       string `json:"name"`
	SocketType string `json:"socket_type"`
	Protocol   string `json:"protocol"`
	User       string `json:"user"`
	Server     string `json:"server"`
	Args       string `json:"args"`
	Source     string `json:"source"`
}

// XinetdService is one service section of the xinetd configuration.
type XinetdService struct {
	Name string `json:"name"`
	// Disabled is true when the service says disable = yes, or the defaults
	// section disables it (its disabled list, or an enabled list without it).
	// One that the enabled list names is on: disable = yes counts for some
	// xinetds only.
	Disabled bool `json:"disabled"`
	// Settings are the section's other attributes (socket_type, protocol,
	// user, server, only_from, ...), in lower case, with += values appended and
	// -= values taken away. For id, flags, server and server_args the first line
	// counts, and only one with "=", as for xinetd; id and server have to have
	// one value.
	Settings map[string]string `json:"settings"`
	Source   string            `json:"source"`
}

// unitDirs are the unit search path, highest precedence first
// (systemd.unit(5)). The transient, control and generator directories exist
// on a running system: units of systemd-run, "systemctl set-property" and the
// generators.
var unitDirs = []string{
	"/etc/systemd/system.control", "/run/systemd/system.control", "/run/systemd/transient", "/run/systemd/generator.early",
	"/etc/systemd/system", "/etc/systemd/system.attached", "/run/systemd/system", "/run/systemd/system.attached", "/run/systemd/generator",
	"/usr/local/lib/systemd/system", "/usr/lib/systemd/system", "/lib/systemd/system", "/run/systemd/generator.late",
}

var unitSuffixes = []string{".service", ".socket", ".target", ".timer", ".path", ".mount", ".automount", ".swap", ".slice", ".scope", ".device"}

// rcDirs hold the SysV start links of the boot runlevels.
var rcDirs = []string{
	"/etc/rcS.d", "/etc/rc2.d", "/etc/rc3.d", "/etc/rc4.d", "/etc/rc5.d",
	"/etc/rc.d/rc2.d", "/etc/rc.d/rc3.d", "/etc/rc.d/rc4.d", "/etc/rc.d/rc5.d",
}

const (
	inetdConf  = "/etc/inetd.conf"
	inetdDir   = "/etc/inetd.d" // read by inetutils-inetd
	xinetdConf = "/etc/xinetd.conf"
)

type servicesCollector struct{}

func (servicesCollector) Name() string          { return "services" }
func (servicesCollector) Version() int          { return 13 }
func (servicesCollector) Access() engine.Access { return engine.AccessFilesystem }
func (servicesCollector) Type() reflect.Type    { return reflect.TypeFor[Services]() }

func (servicesCollector) Collect(ctx context.Context, h *hostfs.Host) (engine.Facts, error) {
	s, r, err := readServices(ctx, h)
	skipped := slices.Concat(r.skipped, r.unitProblems)
	f := engine.Facts{Value: s, Complete: len(skipped) == 0, Skipped: skipped}
	partial := func(problems ...string) { // what is started, for these reasons
		if len(problems) > 0 {
			f.Partial, f.Skipped = []string{"started"}, append(f.Skipped, problems...)
		}
	}
	if err != nil {
		// Without the active units, a running service can hide.
		f.Unknown = []string{"active", "inactive"}
		partial(err.Error())
	}
	partial(r.unknownPrograms...)
	if r.sockets != nil {
		partial(r.sockets.Error())
	}
	if partial(slices.Sorted(maps.Values(r.unsureUnits))...); len(r.unsureUnits) > 0 {
		f.Partial = []string{"started", "units"}
	}
	return f, nil
}

// readServices reads the services of the target. The error says why the
// active units are not known; the reader's skipped, unitProblems and sockets say what else
// is missing.
func readServices(ctx context.Context, h *hostfs.Host) (*Services, *serviceReader, error) {
	r := newServiceReader(ctx, h)
	s := &Services{Units: r.units(), SysV: r.sysv(), Inetd: r.inetd(), Xinetd: r.xinetd(ctx), Active: map[string]string{}, Inactive: map[string]string{}, Published: []string{}}
	s.Systemd, s.BySystemd, s.InContainer = r.systemd, r.bySystemd, h.Live && inContainer(h.FS)
	states, err := systemdUnitStates(ctx, h)
	if states != nil {
		s.Active = states.active
		for name, u := range s.Units {
			unit := r.unitFiles.canonical(name)
			state := states.stopped(unit)
			if state == "" || !u.Enabled || u.Masked {
				continue
			}
			if state == "dead" && s.InContainer && r.skippedInContainer(unit) {
				state = "condition"
			}
			s.Inactive[name] = state
		}
	}
	maps.DeleteFunc(s.Active, func(name, state string) bool {
		script := r.scriptUnit(name)
		return state == "exited" && script != "" && !r.scriptRuns(script)
	})
	s.Started = r.started(ctx, s)
	if err == nil && ctx.Err() != nil {
		err = fmt.Errorf("which services are started is not known: %w", ctx.Err())
	}
	if h.Live {
		s.Started, r.sockets = listeners(ctx, h, s.Started)
		for _, o := range s.Started {
			if o.Kind == "published" && !slices.Contains(s.Published, o.Service) {
				s.Published = append(s.Published, o.Service)
			}
		}
	}
	return s, r, err
}

// unitStates are the states that a running systemd has its units in.
type unitStates struct {
	active map[string]string // see Services.Active
	idle   map[string]string // the sub-state of the others that systemd knows: "dead" or "failed"
	queued map[string]bool   // those of them that wait for their turn to start
}

// stopped returns why a unit is not running, as Services.Inactive says it; "" when it is active or about to start.
func (s *unitStates) stopped(name string) string {
	switch state, ok := s.active[name]; {
	case strings.Contains(state, "auto-restart"):
		return "auto-restart"
	case ok || s.queued[name]:
		return ""
	}
	return cmp.Or(s.idle[name], "dead") // systemd forgets a unit that nothing uses
}

// systemdUnitStates asks systemd for the state of its units on a live target that runs it (sd_booted(3): /run/systemd/system
// exists). It is nil without an error when there is no such systemd.
func systemdUnitStates(ctx context.Context, h *hostfs.Host) (*unitStates, error) {
	if !h.Live {
		return nil, nil
	}
	switch _, err := h.FS.Stat("/run/systemd/system"); {
	case errors.Is(err, fs.ErrNotExist):
		return nil, nil // nothing is active as a systemd unit
	case err != nil:
		return nil, err
	}
	return listUnits(ctx, h)
}

// inContainer reports whether a running systemd runs in a container: WSL, one of LXC, systemd-nspawn or Podman, whose manager tells it so
// (it writes that to /run/systemd/container), or one of Podman or Docker. Another one that leaves none of these files is not seen.
func inContainer(fsys hostfs.FS) bool {
	_, err := fsys.Lstat("/run/systemd/system")
	return err == nil && containerMarked(fsys)
}

// containerMarked is inContainer for a target whose init is not asked for.
func containerMarked(fsys hostfs.FS) bool {
	return inWSL(fsys) || slices.ContainsFunc([]string{"/run/systemd/container", "/run/.containerenv", "/.dockerenv"}, func(name string) bool {
		_, err := fsys.Lstat(name)
		return err == nil
	})
}

// inWSL reports whether systemd takes the target for WSL, which is a container for it, by the name of the kernel.
func inWSL(fsys hostfs.FS) bool {
	release, _ := fsys.ReadFile("/proc/sys/kernel/osrelease")
	return bytes.Contains(release, []byte("Microsoft")) || bytes.Contains(release, []byte("WSL"))
}

// capSysTime is the capability to set the clock, as a bit of the sets in /proc/PID/status.
const capSysTime = 1 << 25

// skippedInContainer reports whether systemd did not start a unit because the container does not meet its conditions on the virtualization
// and on the capability to set the clock. All conditions have to be met, and of the triggering ones ("|") one (systemd.unit(5)): with one of
// those that is not known here, the unit is not taken for skipped.
func (r *serviceReader) skippedInContainer(name string) bool {
	unmet, triggers, mayTrigger := false, false, false
	for _, c := range r.unitFiles.load(name).conditions {
		if !strings.HasPrefix(c.key, "Unit.Condition") {
			continue
		}
		if c.value == "" { // takes back all conditions before it
			unmet, triggers, mayTrigger = false, false, false
			continue
		}
		value, trigger := strings.CutPrefix(c.value, "|")
		value, not := strings.CutPrefix(strings.TrimSpace(value), "!")
		met, known := false, true
		switch c.key + "=" + strings.TrimSpace(value) {
		case "Unit.ConditionVirtualization=container":
			met = true
		case "Unit.ConditionVirtualization=wsl":
			met = inWSL(r.fsys)
		case "Unit.ConditionCapability=CAP_SYS_TIME":
			met = r.maySetClock()
		default:
			known = false
		}
		if met = met != not; trigger {
			triggers, mayTrigger = true, mayTrigger || met || !known
		} else {
			unmet = unmet || known && !met
		}
	}
	return unmet || triggers && !mayTrigger
}

// maySetClock reports whether systemd has the capability to set the clock; true when that is not known.
func (r *serviceReader) maySetClock() bool {
	data, _ := r.fsys.ReadFile("/proc/1/status")
	for line := range strings.Lines(string(data)) {
		if set, ok := strings.CutPrefix(line, "CapBnd:"); ok {
			caps, err := strconv.ParseUint(strings.TrimSpace(set), 16, 64)
			return err != nil || caps&capSysTime != 0
		}
	}
	return true
}

// started lists how services are started; see Services.Started.
func (r *serviceReader) started(ctx context.Context, s *Services) []StartedService {
	out := []StartedService{}
	unit := func(name, kind, source string) {
		for _, program := range r.programs(name) {
			out = append(out, StartedService{Service: serviceName(name), Name: name, Kind: kind, Program: program, Source: source})
		}
	}
	for _, name := range slices.Sorted(maps.Keys(s.Units)) {
		if r.wantedScripts[strings.TrimSuffix(name, ".service")] != "" {
			continue // the script is below
		}
		if u := s.Units[name]; u.Enabled && !u.Masked && ctx.Err() == nil {
			unit(name, "unit", u.Source)
		}
	}
	for _, name := range slices.Sorted(maps.Keys(s.Active)) {
		if ctx.Err() == nil {
			unit(name, "active", "systemctl list-units")
		}
	}
	for _, name := range slices.Sorted(maps.Keys(r.openrc)) {
		if ctx.Err() != nil {
			break
		}
		programs, problem := r.openrcPrograms(name, r.openrc[name])
		if problem != "" {
			r.unitProblems = append(r.unitProblems, problem)
		}
		if len(programs) == 1 && programs[0] == "" {
			programs = nil
		}
		if programs = r.withDaemons(programs, r.daemonsOf(r.openrc[name].script), "the init script "+r.openrc[name].script); len(programs) == 0 {
			programs = []string{""}
		}
		for _, program := range programs {
			out = append(out, StartedService{Service: name, Name: name, Kind: "openrc", Program: program, Source: r.openrc[name].source})
		}
	}
	for _, name := range slices.Sorted(maps.Keys(s.SysV)) {
		if _, ok := r.openrc[name]; ok || ctx.Err() != nil {
			continue
		}
		// systemd ignores a script when a unit of the same name exists. Another init does not.
		sv, link := s.SysV[name], r.wantedScripts[name]
		if link != "" || sv.Enabled && (!r.bySystemd || s.Units[name+".service"].Source == "") {
			for _, program := range r.scriptServers(name) {
				out = append(out, StartedService{Service: name, Name: name, Kind: "sysv", Program: program, Source: cmp.Or(link, sv.Source)})
			}
			if unit := r.madeUnit(name); len(unit.exec)+len(unit.pre)+len(unit.post) > 0 { // of its drop-ins
				for _, program := range r.programs(strings.TrimSuffix(name, ".sh") + ".service") {
					if program != "" {
						out = append(out, StartedService{Service: name, Name: name, Kind: "sysv", Program: program, Source: cmp.Or(link, sv.Source)})
					}
				}
			}
		}
	}
	out = append(out, r.ofInittab()...)
	for i := 0; i < len(s.Inetd) && ctx.Err() == nil; i++ {
		svc := s.Inetd[i]
		commands := svc.commands(r.unitFiles)
		if i+1 < len(s.Inetd) && s.Inetd[i+1].Source == svc.Source && s.Inetd[i+1].Name == svc.Name { // another reading of it
			i++
			commands = append(commands, s.Inetd[i].commands(r.unitFiles)...)
		}
		out = append(out, r.ofInetd(StartedService{Service: svc.serviceName(), Name: svc.Name, Kind: "inetd", Source: svc.Source}, commands)...)
	}
	for _, svc := range s.Xinetd {
		if !svc.Disabled && ctx.Err() == nil {
			out = append(out, r.ofInetd(StartedService{Service: svc.Name, Name: svc.Name, Kind: "xinetd", Source: svc.Source}, svc.commands(r.unitFiles))...)
		}
	}
	return out
}

// program returns the program a unit runs: of its own ExecStart, or for a
// socket, path or timer unit of the service it activates.
func (r *serviceReader) program(name string) string {
	service := r.unitFiles.service(name)
	exec := r.unitFiles.load(service).exec
	i := slices.IndexFunc(exec, func(c unitCommand) bool { return !c.invalid })
	if i < 0 {
		return ""
	}
	program, _ := expandSpecifiers(exec[i].program, service)
	return r.unitFiles.findProgram(program)
}

// programs returns the program that a unit runs, "" when it is not known, and
// every other one that its commands run and that a check wants off. One that the
// program itself runs is there instead of it, such as that of "sh -c".
func (r *serviceReader) programs(name string) []string {
	first := r.program(name)
	service := r.unitFiles.service(name)
	servers, of, unknown := r.unitFiles.serversOf(service)
	for _, source := range unknown {
		if p := service + ": which program it starts is not known (" + source + ")"; !slices.Contains(r.unknownPrograms, p) {
			r.unknownPrograms = append(r.unknownPrograms, p)
		}
	}
	programs := servers
	if !slices.Contains(servers, first) && !slices.Contains(of, 0) {
		programs = append([]string{first}, servers...)
	}
	for _, runs := range r.unitFiles.runsOf(service) {
		programs = r.withDaemons(programs, runs, service)
		if p := service + ": which program it starts is not known, because a script cannot be read"; runs.hidden && len(unknown) == 0 && !slices.Contains(r.unknownPrograms, p) {
			r.unknownPrograms = append(r.unknownPrograms, p)
		}
	}
	return programs
}

// withDaemons adds the daemons that a unit, an init script or init runs to its programs.
func (r *serviceReader) withDaemons(programs []string, runs *daemonRuns, place string) []string {
	for _, p := range runs.programs() {
		if !slices.ContainsFunc(programs, func(has string) bool { return path.Base(has) == path.Base(p) }) {
			programs = append(programs, p)
		}
	}
	problem := ""
	if name := runs.unsure(); name != "" {
		problem = place + " runs a program that is not known and may be " + name
	} else if runs.unknown() && !runs.hidden { // the callers know of a script that cannot be read
		problem = "which program " + place + " starts is not known, because a file that it reads cannot be read"
	}
	if problem != "" && !slices.Contains(r.unknownPrograms, problem) {
		r.unknownPrograms = append(r.unknownPrograms, problem)
	}
	return programs
}

// scriptServers returns the programs that an init script starts and that a
// check wants off; only "" when it names none.
func (r *serviceReader) scriptServers(name string) []string {
	script := initScript(r.fsys, name)
	text, err := r.fsys.ReadFile(script)
	if hostfs.IsMissing(err) {
		return []string{""}
	}
	if err != nil || len(text) > maxScript {
		r.unknownPrograms = append(r.unknownPrograms, "which program the init script "+script+" starts is not known")
		r.daemonsOf(script).hides()
		return []string{""}
	}
	servers, vars := r.namedServers(script, string(text), map[string]string{}, "start")
	// The scripts of Debian that init-d-script runs only set DAEMON.
	r.daemonsOf(script).holds(firstWord(vars["DAEMON"]))
	if p := firstWord(vars["DAEMON"]); unwantedServer.MatchString(path.Base(p)) {
		c := &commandReader{units: r.unitFiles, servers: servers}
		c.add(p)
		servers = c.servers
	}
	servers = r.withDaemons(servers, r.daemonsOf(script), "the init script "+script)
	if len(servers) == 0 {
		return []string{""}
	}
	return servers
}

// namedServers returns the servers that a check wants off and that a script
// names, and the variables it sets. vars are those it starts with.
func (r *serviceReader) namedServers(script, text string, vars map[string]string, args ...string) ([]string, map[string]string) {
	c := &commandReader{units: r.unitFiles, vars: map[string]string{}, lost: map[string]bool{}, dir: "/", work: maxCommandWork, daemons: r.daemonsOf(script), functions: functionsOf(script, text)}
	c.daemons.work, c.daemons.seen = maxDaemonWork, map[string]bool{}
	c.daemons.calls(path.Base(script))
	c.env = func(name string) (string, varState) {
		if v, ok := vars[name]; ok {
			return v, varSet
		}
		return "", varUnset
	}
	c.read(text, append([]string{script}, args...), 0)
	return c.servers, c.vars
}

// daemonsOf returns what is known of the daemons that an init script, or the command of a line of an inittab, runs.
func (r *serviceReader) daemonsOf(place string) *daemonRuns {
	if r.daemonRuns == nil {
		r.daemonRuns = map[string]*daemonRuns{}
	}
	if r.daemonRuns[place] == nil {
		r.daemonRuns[place] = newDaemonRuns(r.unitFiles)
	}
	return r.daemonRuns[place]
}

// startedBySystemd reports whether systemd starts the target. It is taken to
// when there is no init: nothing starts a container's services.
func (r *serviceReader) startedBySystemd(live bool) bool {
	if path.Base(r.initProgram(live)) == "systemd" {
		return true
	}
	_, err := r.fsys.Lstat("/sbin/init")
	return hostfs.IsMissing(err)
}

// serviceName strips the unit type and instance: telnet@.service → telnet.
func serviceName(unit string) string {
	if dot := strings.LastIndex(unit, "."); dot > 0 {
		unit = unit[:dot]
	}
	if at := strings.Index(unit, "@"); at >= 0 {
		unit = unit[:at]
	}
	return unit
}

// listUnits asks systemd for its units: "UNIT LOAD ACTIVE SUB DESCRIPTION" lines, with a JOB before the description for the units
// that have one, as "start" while the system boots.
func listUnits(ctx context.Context, h *hostfs.Host) (*unitStates, error) {
	out, err := h.Runner.Run(ctx, hostfs.SystemctlListUnits)
	if err != nil {
		return nil, err
	}
	if out.ExitCode != 0 {
		return nil, fmt.Errorf("systemctl list-units exited with status %d: %s", out.ExitCode, firstLine(out.Stderr))
	}
	var lines []listedUnit
	column := len(out.Stdout) // where the jobs are, or the descriptions when no unit has a job: counted from the sub-state
	for line := range strings.Lines(string(out.Stdout)) {
		f := strings.Fields(line)
		if len(f) > 0 && (f[0] == "●" || f[0] == "*") {
			f = f[1:] // a marker for failed or not-found units
		}
		if len(f) < 4 || !isUnitName(f[0]) {
			return nil, fmt.Errorf("systemctl list-units: unexpected line %q", strings.TrimSpace(line))
		}
		next := len(f[3]) + blanksAfter(line, f[:4])
		lines, column = append(lines, listedUnit{f, next}), min(column, next)
	}
	// Units without a job have blanks in the column of the jobs, and there is no such column when no unit has one. So a description that
	// begins with "start" is not taken for a job.
	hasJobs := slices.ContainsFunc(lines, func(l listedUnit) bool { return l.next > column })
	states := &unitStates{active: map[string]string{}, idle: map[string]string{}, queued: map[string]bool{}}
	for _, l := range lines {
		name, active, sub := l.fields[0], l.fields[2], l.fields[3]
		if active != "inactive" && active != "failed" {
			states.active[name] = sub
			continue
		}
		states.idle[name] = sub
		states.queued[name] = hasJobs && l.next == column && len(l.fields) > 4 && (l.fields[4] == "start" || l.fields[4] == "restart")
	}
	return states, nil
}

// listedUnit is a line of systemctl list-units: its words, and where the one after the sub-state is, counted from the sub-state.
type listedUnit struct {
	fields []string
	next   int
}

// blanksAfter counts the blanks after words, which line begins with.
func blanksAfter(line string, words []string) int {
	for _, w := range words {
		_, line, _ = strings.Cut(line, w)
	}
	return len(line) - len(strings.TrimLeft(line, " "))
}

func firstLine(b []byte) string {
	s, _, _ := strings.Cut(strings.TrimSpace(string(b)), "\n")
	return s
}

type serviceReader struct {
	fsys      hostfs.FS
	unitFiles *unitFiles
	systemd   bool
	openrc    map[string]openrcService // that OpenRC starts, by name
	initLines []inittabLine            // of /etc/inittab, that a boot runs
	runlevels []string                 // those of OpenRC that a boot goes through
	rcFiles   []string                 // see rcConfFiles
	skipped   []string
	// unitProblems are what could not be read of single units, started or not.
	unitProblems []string
	// unknownPrograms are the started services that may run any program.
	unknownPrograms []string
	bySystemd       bool // systemd starts the target
	unitDirUnread   bool // a unit directory could not be read
	linksAreAliases bool // see isLinked
	wantsByName     bool // see wantsNothing
	// wantedScripts are the init scripts that a unit directory enables under
	// the name of a unit that has no file, by name, with the link that does:
	// systemd makes the unit from the script.
	wantedScripts map[string]string
	madeUnits     map[string]bool // the units that systemd makes of them
	// unsureUnits are the enabled units without a file that a script which
	// cannot be read may provide, by name, and why. They are not in Units.
	unsureUnits map[string]string
	// daemonRuns are the daemons that an init script, a line of an inittab or an entry of inetd runs, by its path or its place.
	daemonRuns map[string]*daemonRuns
	// inetdCommands are what the entries of inetd and xinetd run, by place, and inetdWork is what is left of maxInetdWork.
	inetdCommands map[string][]inetdCommand
	inetdWork     int
	sockets       error // why the listening sockets are not known
}

// newServiceReader returns a reader that knows what starts the target.
func newServiceReader(ctx context.Context, h *hostfs.Host) *serviceReader {
	r := &serviceReader{fsys: h.FS, unitFiles: newUnitFiles(ctx, h.FS, h.Live), wantedScripts: map[string]string{}, madeUnits: map[string]bool{}, unsureUnits: map[string]string{},
		inetdCommands: map[string][]inetdCommand{}, inetdWork: maxInetdWork}
	r.openrc, r.bySystemd = r.openrcServices(h.Live), r.startedBySystemd(h.Live)
	os, err := hostfs.DetectOS(h.FS)
	r.linksAreAliases = err == nil && os.Family == hostfs.FamilyRHEL && os.VersionMajor == 7
	r.wantsByName = err == nil && os.Supported && !r.linksAreAliases
	return r
}

// readDir lists dir; a missing directory is empty, an unreadable one is
// recorded as skipped.
func (r *serviceReader) readDir(dir string) []hostfs.FileInfo {
	entries, err := r.fsys.ReadDir(dir)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil
	case err != nil:
		r.skipped = append(r.skipped, err.Error())
		return nil
	}
	return entries
}

func (r *serviceReader) readFile(name string) ([]byte, bool) {
	data, err := r.fsys.ReadFile(name)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil, false
	case err != nil:
		r.skipped = append(r.skipped, err.Error())
		return nil, false
	}
	return data, true
}

func isUnitName(name string) bool {
	return slices.ContainsFunc(unitSuffixes, func(s string) bool { return strings.HasSuffix(name, s) && len(name) > len(s) })
}

// units reads the unit files, their drop-ins and the .wants/.requires links
// of every unit directory.
func (r *serviceReader) units() map[string]Unit {
	units := map[string]Unit{}
	var wantDirs []string
	for _, dir := range unitDirs {
		entries, err := r.fsys.ReadDir(dir)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			continue
		case err != nil:
			r.skipped, r.unitDirUnread = append(r.skipped, err.Error()), true
			continue
		}
		r.systemd = true
		for _, e := range entries {
			name := path.Base(e.Path)
			switch {
			case e.IsDir() && (strings.HasSuffix(name, ".wants") || strings.HasSuffix(name, ".requires") || strings.HasSuffix(name, ".upholds")):
				wantDirs = append(wantDirs, e.Path)
			case strings.HasSuffix(name, ".d") && (e.IsDir() || e.IsSymlink()):
				r.unitFiles.dropins[name] = append(r.unitFiles.dropins[name], e.Path)
			case !isUnitName(name):
			case units[name].Source != "":
				// Shadowed by a directory of higher precedence.
			default:
				units[name] = r.unitFile(e)
			}
		}
	}
	for _, dir := range wantDirs {
		for _, e := range r.readDir(dir) {
			name := path.Base(e.Path)
			if !isUnitName(name) {
				continue
			}
			u, known := units[name]
			stray := !known && e.IsSymlink() && r.wantsNothing(name, e.Path)
			if !known && e.IsSymlink() && !stray {
				// A link to a unit file of another name, or to nothing: what
				// it points at is what the unit is.
				u = r.unitFile(e)
			}
			if stray || e.IsSymlink() && r.unitGone(units, name, e.Path) {
				if !r.madeOfScript(units, name, e.Path) {
					continue
				}
				u.File = ""
			}
			if !u.Enabled {
				u.Enabled, u.Source = true, e.Path
			}
			if u.File == "" && u.AliasOf == "" {
				u.File = templateFile(units, name)
			}
			units[name] = u
		}
	}
	for _, name := range slices.Sorted(maps.Keys(units)) {
		u := units[name]
		// Not before all drop-ins and aliases are known.
		if script := r.scriptUnit(name); u.Enabled && !u.Masked && path.Ext(name) == ".service" && script != "" && !r.scriptRuns(script) {
			u.Enabled, u.Source = false, cmp.Or(u.File, u.Source)
			units[name] = u
		}
		if u.Masked || u.AliasOf != "" {
			continue
		}
		if f := templateFile(units, name); f != "" && isInstanceOf(name, path.Base(u.File)) {
			u.File = f
			units[name] = u
		}
		switch path.Ext(name) {
		case ".service":
			u.Exec = r.program(name)
			units[name] = u
			fallthrough
		case ".socket", ".timer", ".path":
			r.unitProblems = append(r.unitProblems, r.unitFiles.load(name).problems...)
		}
	}
	return units
}

// unitFile describes the unit whose file (or link) is e.
func (r *serviceReader) unitFile(e hostfs.FileInfo) Unit {
	u := Unit{File: e.Path, Source: e.Path}
	switch {
	case e.IsSymlink():
		target, err := r.fsys.ReadLink(e.Path)
		if err == nil && !path.IsAbs(target) {
			// Relative to the link's directory: EL7 links dracut's units
			// as ../../dracut/modules.d/98systemd/<unit>.
			target = path.Join(path.Dir(e.Path), target)
		}
		switch {
		case err != nil:
			r.skipped = append(r.skipped, err.Error())
		case target == "/dev/null":
			u.Masked, u.File = true, ""
		case path.Base(target) != path.Base(e.Path) && !isInstanceOf(path.Base(e.Path), path.Base(target)) && !r.isLinked(e.Path, target):
			u.AliasOf, u.File = path.Base(target), ""
			r.unitFiles.aliasOf[path.Base(e.Path)] = u.AliasOf
		default:
			u.File = target // a linked unit file, or an instance's template
		}
	case e.Size == 0 && !e.IsDir():
		u.Masked, u.File = true, ""
	}
	if name := path.Base(e.Path); u.File != "" && !isInstanceOf(name, path.Base(u.File)) {
		// Read through the link itself, so it resolves as the kernel would. Of
		// a link to a template systemd uses only the name: the template is the
		// one that its search path finds.
		r.unitFiles.files[name] = e.Path
	}
	return u
}

// isLinked reports whether a link in a unit directory goes to a file outside of them ("systemctl link /opt/app/app-1.2.service"): the
// unit has the name of the link, and another one that has the name of the file is not the same. Compared with systemd 249 and 252; 219 takes
// both for one unit.
func (r *serviceReader) isLinked(link, target string) bool {
	return slices.Contains(unitDirs, path.Dir(link)) && !slices.Contains(unitDirs, path.Dir(target)) && !r.linksAreAliases
}

// isInstanceOf reports whether a unit is an instance of a template
// (getty@tty1.service of getty@.service).
func isInstanceOf(name, template string) bool {
	prefix, instance, suffix, _ := unitNameParts(name)
	return instance != "" && template == prefix+"@"+suffix
}

// templateFile returns the file of an instance's template unit
// (getty@tty1.service → getty@.service).
func templateFile(units map[string]Unit, name string) string {
	at := strings.Index(name, "@")
	if at < 0 {
		return ""
	}
	return units[name[:at+1]+name[strings.LastIndex(name, "."):]].File
}

// sysv reads /etc/init.d and what starts its scripts at boot: the start links
// of the boot runlevels, or OpenRC.
func (r *serviceReader) sysv() map[string]SysVScript {
	scripts := map[string]SysVScript{}
	for _, dir := range []string{"/etc/init.d", "/etc/rc.d/init.d"} {
		for _, e := range r.readDir(dir) {
			if name := path.Base(e.Path); !e.IsDir() && !strings.HasPrefix(name, ".") && name != "README" {
				if _, seen := scripts[name]; !seen {
					scripts[name] = SysVScript{Source: e.Path}
				}
			}
		}
	}
	for _, dir := range rcDirs {
		for _, e := range r.readDir(dir) {
			if !strings.HasPrefix(path.Base(e.Path), "S") || !e.IsSymlink() {
				continue
			}
			target, err := r.fsys.ReadLink(e.Path)
			if err != nil {
				r.skipped = append(r.skipped, err.Error())
				continue
			}
			name := path.Base(target)
			if s, ok := scripts[name]; ok && !s.Enabled && r.madeUnitRuns(name) {
				scripts[name] = SysVScript{Enabled: true, Source: e.Path}
			}
		}
	}
	for name, o := range r.openrc {
		if s := scripts[name]; o.enabled && !s.Enabled {
			scripts[name] = SysVScript{Enabled: true, Source: o.source}
		}
	}
	return scripts
}

// inetd reads the active lines of /etc/inetd.conf and /etc/inetd.d:
// name socket-type protocol wait/nowait user server [args].
func (r *serviceReader) inetd() []InetdService {
	out := []InetdService{}
	files := []string{inetdConf}
	for _, e := range r.readDir(inetdDir) {
		if !e.IsDir() {
			files = append(files, e.Path)
		}
	}
	for _, file := range files {
		data, ok := r.readFile(file)
		if !ok {
			continue
		}
		entries, err := inetdEntries(file, data, " ")
		if err != nil {
			r.skipped = append(r.skipped, fmt.Sprintf("%s: the rest of the file was not read (%v)", file, err))
		}
		if !bytes.Contains(data, []byte("\\\n")) && !bytes.Contains(data, []byte("\\\r\n")) {
			out = append(out, entries...)
			continue
		}
		// Only the inetd of BusyBox joins lines, with nothing between them: "in.tel\" and "netd" are one word. For the others the
		// first line has its words, and the next line is an entry of its own.
		joined, _ := inetdEntries(file, data, "")
		single, _ := inetdEntries(file, data, "\n")
		bySource := map[string]InetdService{}
		for _, e := range joined {
			bySource[e.Source] = e
		}
		known := map[string]bool{}
		for _, e := range entries {
			out = append(out, e)
			if j, ok := bySource[e.Source]; ok && j != e {
				out = append(out, j) // right behind it: see started
			}
			known[e.Source] = true
		}
		for _, e := range append(joined, single...) {
			if !known[e.Source] && slices.Contains(inetdSockets, e.SocketType) {
				out = append(out, e)
				known[e.Source] = true
			}
		}
	}
	return out
}

// inetdEntries reads the entries of a file. A line ending in a backslash continues on the next one, with glue between them; with
// "\n" it does not. An entry is reported at the line it starts on.
func inetdEntries(file string, data []byte, glue string) ([]InetdService, error) {
	var out []InetdService
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	var f []string // of the entry that is read
	start := 0
	end := func() {
		if len(f) >= 6 {
			out = append(out, InetdService{
				Name: f[0], SocketType: f[1], Protocol: f[2], User: f[4], Server: f[5],
				Args: strings.Join(f[6:], " "), Source: fmt.Sprintf("%s:%d", file, start),
			})
		}
		f = nil
	}
	for line := 1; sc.Scan(); line++ {
		text, first := sc.Text(), line
		if glue != "\n" && strings.HasSuffix(text, `\`) {
			var all strings.Builder
			for strings.HasSuffix(text, `\`) {
				all.WriteString(strings.TrimSuffix(text, `\`) + glue)
				if text = ""; sc.Scan() {
					line++
					text = sc.Text()
				}
			}
			text = all.String() + text
		}
		if i := strings.Index(text, " #"); i >= 0 {
			text = text[:i] // a trailing comment
		}
		words := strings.Fields(text)
		if len(words) == 0 || strings.HasPrefix(words[0], "#") {
			end()
			continue
		}
		// openbsd-inetd takes an indented line for more of the one before, the others for an entry of its own.
		if len(f) > 0 && (text[0] == ' ' || text[0] == '\t') && !isInetdEntry(words) {
			f = append(f, words...)
			continue
		}
		end()
		f, start = words, first
	}
	end()
	return out, sc.Err()
}

// isInetdEntry reports whether the words of a line are an entry on their own.
func isInetdEntry(words []string) bool {
	return len(words) >= 6 && slices.Contains(inetdSockets, words[1])
}

var inetdSockets = []string{"stream", "dgram", "raw", "rdm", "seqpacket"}

// xinetd reads /etc/xinetd.conf and the files of its includedir lines.
func (r *serviceReader) xinetd(ctx context.Context) []XinetdService {
	out := []XinetdService{}
	data, ok := r.readFile(xinetdConf)
	if !ok {
		return out
	}
	x := &xinetdParser{r: r, ctx: ctx, disabled: map[string]bool{}}
	x.parse(xinetdConf, data)
	// An includedir or include in an included file is followed too.
	for i := 0; i < len(x.includeDirs); i++ {
		if i >= xinetdMaxIncludes {
			r.skipped = append(r.skipped, "xinetd: too many includedir lines; the rest are not read")
			break
		}
		for _, e := range r.readDir(xinetdPath(strings.TrimRight(x.includeDirs[i], "/") + "/.")) {
			// xinetd skips names with a dot or ending in a tilde.
			name := path.Base(e.Path)
			if e.IsDir() || strings.Contains(name, ".") || strings.HasSuffix(name, "~") {
				continue
			}
			if data, ok := r.readFile(e.Path); ok {
				x.parse(e.Path, data)
			}
		}
	}
	for i := range x.services {
		s := &x.services[i]
		id := strings.ToLower(cmp.Or(s.Settings["id"], s.Name))
		switch {
		case x.disabled[id]:
			s.Disabled = true
		case x.enabled != nil:
			// A name in it wins over "disable = yes" for xinetd 2.3.15 of Red Hat and Amazon, and from source. That of
			// Debian, Ubuntu and SUSE keeps the service off. Which one reads the file is not known.
			s.Disabled = !x.enabled[id]
		default:
			s.Disabled = strings.EqualFold(s.Settings["disable"], "yes")
		}
		delete(s.Settings, "disable")
	}
	if err := ctx.Err(); err != nil {
		r.skipped = append(r.skipped, "xinetd: the configuration was not read to its end: "+err.Error())
	}
	return x.services
}

const xinetdMaxIncludes = 50

type xinetdParser struct {
	r                 *serviceReader
	ctx               context.Context
	services          []XinetdService
	includeDirs       []string
	includes          int             // include files read
	disabled, enabled map[string]bool // ids in lower case, from the defaults sections; enabled nil when not set
}

// xinetdLines are the lines of a section by the name of the setting.
type xinetdLines map[string][]xinetdLine

type xinetdLine struct {
	op     string // =, += or -=
	values []string
}

// settings are the values that xinetd has after the lines. The work is bounded by their length.
func (lines xinetdLines) settings() map[string]string {
	out := map[string]string{}
	for attr, all := range lines {
		values := []string{}
		switch attr {
		case "disable":
			// Another value than yes and no turns a service off too, but some take a yes or no behind it then.
			for _, l := range all {
				if l.op != "=" || len(l.values) != 1 {
					continue
				}
				if values = []string{"yes"}; strings.EqualFold(l.values[0], "yes") {
					break
				} else if strings.EqualFold(l.values[0], "no") {
					values = l.values
					break
				}
			}
			if len(values) == 0 {
				continue
			}
		case "id", "server", "flags", "server_args":
			// xinetd passes over any other operator, over a line without a value, and for the
			// first two over one with several, such as "yes # a comment". The first line that is left counts.
			i := slices.IndexFunc(all, func(l xinetdLine) bool {
				return l.op == "=" && (len(l.values) == 1 || len(l.values) > 1 && (attr == "flags" || attr == "server_args"))
			})
			if i < 0 {
				continue
			}
			values = all[i].values
		default:
			removed := map[string]bool{} // by the lines below
			for _, l := range slices.Backward(all) {
				for _, v := range slices.Backward(l.values) {
					if l.op == "-=" {
						removed[v] = true
					} else if !removed[v] {
						values = append(values, v)
					}
				}
				if l.op == "=" {
					break
				}
			}
			slices.Reverse(values)
		}
		out[attr] = strings.Join(values, " ")
	}
	return out
}

const (
	xinetdSpace   = " \t\v\f\r" // what C calls a space
	xinetdMaxLine = 8192        // of the buffer of xinetd, with the end of the line
	xinetdWord    = "a word on its own"
)

// parse reads a file as xinetd does: "service <name>" or "defaults", a line with only "{", the settings, and a line with only
// "}". Whatever else stands there makes xinetd pass over all up to the next line with only "}".
func (x *xinetdParser) parse(file string, data []byte) {
	line := 0
	reported := false
	// misread reports once that xinetd can read something else than what is read here.
	misread := func(at int, why string) {
		if !reported {
			x.r.skipped = append(x.r.skipped, fmt.Sprintf("%s:%d: %s, and what xinetd reads then is not known", file, at, why))
		}
		reported = true
	}
	if i := bytes.IndexByte(data, 0); i >= 0 {
		misread(bytes.Count(data[:i], []byte("\n"))+1, "a NUL byte")
	}
	next := func() (string, bool) {
		for x.ctx.Err() == nil && len(data) > 0 {
			var row []byte
			row, data, _ = bytes.Cut(data, []byte("\n"))
			line++
			if len(row) >= xinetdMaxLine {
				misread(line, "a line that is too long for xinetd")
			}
			if text := bytes.TrimLeft(row, xinetdSpace); len(text) > 0 && text[0] != '#' {
				return string(row), true
			}
		}
		return "", false
	}
	only := func(text, brace string) bool { return strings.Trim(text, xinetdSpace) == brace }
	skip := func() {
		for text, ok := next(); ok && !only(text, "}"); {
			text, ok = next()
		}
	}
	// word is the line of a word on its own in a service. For some xinetds it takes a part of the next lines with it, up to the
	// next "}" at most: the service is off for all of them, and a service behind it can only be missed. But a line that turns a
	// service off can be missed too, or one that makes xinetd pass over a service.
	word := 0
	// section reads the settings of a section, and reports whether it ends well.
	section := func(set func(attr, op string, values []string)) bool {
		for {
			text, ok := next()
			if !ok || only(text, "}") {
				return ok
			}
			attr, op, values := xinetdAttr(text)
			if attr == "" {
				if !strings.ContainsAny(strings.TrimLeft(text, xinetdSpace), xinetdSpace+"=") {
					word = line
					if rest := bytes.TrimLeft(data, xinetdSpace+"\n"); len(rest) > 0 && strings.IndexByte("=+-", rest[0]) >= 0 {
						misread(word, xinetdWord) // the word can be a name for it
					}
				}
				return false
			}
			set(attr, op, values)
		}
	}
	defaults := false // the file had them
	for {
		text, ok := next()
		if !ok {
			break
		}
		words := append(xinetdWords(text), "") // a line can have other spaces only
		keyword, name, start := strings.ToLower(words[0]), "", line
		if len(words) > 1 {
			name = words[1]
		}
		opened := false // a section
		if keyword == "service" && name != "" || keyword == "defaults" {
			text, _ := next()
			opened = only(text, "{")
		}
		if word > 0 && (keyword != "service" || !opened) {
			misread(word, xinetdWord)
		}
		switch {
		case keyword == "includedir" && name != "":
			x.includeDirs = append(x.includeDirs, name)
		case keyword == "include" && name != "":
			if x.includes >= xinetdMaxIncludes {
				if x.includes++; x.includes == xinetdMaxIncludes+1 {
					x.r.skipped = append(x.r.skipped, fmt.Sprintf("%s:%d: too many include lines; the rest are not read", file, line))
				}
			} else if data, ok := x.r.readFile(xinetdPath(name)); ok {
				x.includes++
				x.parse(name, data)
			}
		case !opened, keyword == "defaults" && defaults:
			skip()
		case keyword == "defaults":
			if defaults = section(x.setDefault); word > 0 {
				misread(word, xinetdWord)
			}
		default:
			if lines := (xinetdLines{}); section(lines.add) {
				x.services = append(x.services, XinetdService{Name: name, Settings: lines.settings(), Source: fmt.Sprintf("%s:%d", file, start)})
			} else {
				skip()
			}
		}
	}
}

// xinetdPath cleans the path of an include line. It leaves one with "..", which a link before it leads elsewhere, and a file with a
// slash at its end, which xinetd cannot open: those are errors here.
func xinetdPath(name string) string {
	if strings.Contains(name+"/", "/../") || strings.HasSuffix(name, "/") {
		return name
	}
	return path.Clean(name)
}

// setDefault takes a line of a defaults section. All operators add to the lists, "-=" too.
func (x *xinetdParser) setDefault(attr, _ string, values []string) {
	list := x.disabled
	switch attr {
	case "disabled":
	case "enabled":
		if x.enabled == nil {
			x.enabled = map[string]bool{}
		}
		list = x.enabled
	default:
		return
	}
	for _, v := range values {
		list[strings.ToLower(v)] = true
	}
}

func (lines xinetdLines) add(attr, op string, values []string) {
	lines[attr] = append(lines[attr], xinetdLine{op, values})
}

// xinetdWords splits a line as xinetd does. Only a # at the start of a line begins a comment: the words of "yes # x" are
// three values.
func xinetdWords(text string) []string {
	return strings.FieldsFunc(text, func(c rune) bool { return c == ' ' || c == '\t' })
}

// xinetdAttr splits "attr = value ...", "attr += value" or "attr -= value". The name has no case for xinetd, and needs a space
// behind it. attr is "" for a line that xinetd does not take.
func xinetdAttr(text string) (attr, op string, values []string) {
	text = strings.TrimLeft(text, xinetdSpace)
	i := strings.IndexAny(text, xinetdSpace+"=")
	if i < 0 || text[i] == '=' {
		return "", "", nil
	}
	rest := strings.TrimLeft(text[i:], xinetdSpace)
	for _, op := range []string{"=", "+=", "-="} {
		if v, ok := strings.CutPrefix(rest, op); ok {
			return strings.ToLower(text[:i]), op, xinetdWords(v)
		}
	}
	return "", "", nil
}
