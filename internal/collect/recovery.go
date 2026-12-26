package collect

import (
	"context"
	"reflect"
	"slices"
	"strings"

	"github.com/with-developer/vmsctl/internal/engine"
	"github.com/with-developer/vmsctl/internal/facts"
	"github.com/with-developer/vmsctl/internal/hostfs"
)

// RecoveryModes are the `recovery_modes` facts: whether the shells that systemd starts when a boot fails, or when somebody asks for them at the boot loader, need a password.
type RecoveryModes struct {
	// Password is "yes" or "no" for "emergency" and "rescue" (single-user mode): whether the one command of the unit is sulogin, as root's password is asked by
	// it, with nothing that makes it go on without one. A masked unit starts no shell, and is "yes".
	Password map[string]facts.Setting `json:"password"`
}

// Programs that ask for the password of root.
var (
	suloginShells = []string{"/usr/lib/systemd/systemd-sulogin-shell", "/lib/systemd/systemd-sulogin-shell"}
	sulogins      = []string{"/usr/sbin/sulogin", "/sbin/sulogin", "/usr/bin/sulogin", "/bin/sulogin"}
)

type recoveryModesCollector struct{}

func (recoveryModesCollector) Name() string          { return "recovery_modes" }
func (recoveryModesCollector) Version() int          { return 1 }
func (recoveryModesCollector) Access() engine.Access { return engine.AccessFilesystem }
func (recoveryModesCollector) Type() reflect.Type    { return reflect.TypeFor[RecoveryModes]() }

func (recoveryModesCollector) Collect(ctx context.Context, h *hostfs.Host) (engine.Facts, error) {
	m := &RecoveryModes{Password: map[string]facts.Setting{}}
	f := engine.Facts{Value: m, Complete: true}
	if h.Image {
		return f, nil
	}
	r := newServiceReader(ctx, h)
	units := r.units()
	for _, mode := range []string{"emergency", "rescue"} {
		setting, problem := r.asksPassword(mode+".service", units)
		if problem == "" && len(r.skipped) > 0 {
			problem = r.skipped[0]
		}
		if problem != "" {
			f.Unknown, f.Skipped = append(f.Unknown, "password."+mode), append(f.Skipped, problem)
			continue
		}
		m.Password[mode] = setting
	}
	return f, nil
}

// asksPassword looks at the command of one of these units, with its drop-ins. No text of a command is in what it returns.
func (r *serviceReader) asksPassword(unit string, units map[string]Unit) (s facts.Setting, problem string) {
	u, known := units[unit]
	loaded := r.unitFiles.load(unit)
	commands := make([]startCommand, 0, len(loaded.exec))
	for _, c := range loaded.exec {
		commands = append(commands, r.unitFiles.startCommand(loaded, unit, c))
	}
	force, state := r.unitFiles.variable(loaded, unit, "SYSTEMD_SULOGIN_FORCE")
	no := func(why string) (facts.Setting, string) {
		return facts.Setting{Value: "no", Explicit: true, Source: why}, ""
	}
	switch {
	case known && u.Masked:
		return facts.Setting{Value: "yes", Explicit: true, Source: unit + " is masked, so it starts no shell"}, ""
	case len(loaded.problems) > 0:
		return s, loaded.problems[0]
	case !known || len(commands) == 0:
		return no("no ExecStart= of " + unit)
	case len(commands) > 1:
		return no("more than one ExecStart= of " + unit + ", which systemd refuses (" + commands[1].source + "): an empty ExecStart= takes back those before it")
	}
	c, other := commands[0], ""
	for _, run := range slices.Concat(loaded.pre, loaded.post, loaded.stop) {
		if !slices.Contains([]string{"/usr/bin/plymouth", "/bin/plymouth", "/usr/bin/echo", "/bin/echo"}, run.program) || run.shell {
			other = run.source
		}
	}
	for _, line := range loaded.conditions {
		if line.key == "Service.ExecCondition" {
			other = line.source
		}
	}
	shell := slices.Contains(suloginShells, c.program)
	switch {
	case !shell && !slices.Contains(sulogins, c.program):
		return no("another program than sulogin (" + c.source + ")")
	case c.problem != "" || slices.ContainsFunc(c.args, func(a commandArg) bool { return a.open >= 0 }) || shell && state == varUnknown:
		return s, unit + ": what sulogin is started with is not known (" + c.source + ")"
	case loaded.hides != "":
		return s, unit + " can replace programs of the host (" + loaded.hides + ")"
	case other != "":
		return s, unit + " also runs a command that vmsctl does not know, which can be a shell (" + other + ")"
	case shell && state == varSet && !slices.Contains([]string{"", "0", "no", "n", "false", "f", "off"}, strings.ToLower(force.value)):
		return no("SYSTEMD_SULOGIN_FORCE lets root in without a password when the account has none or is locked (" + force.source + ")")
	case !shell && slices.ContainsFunc(c.args, func(a commandArg) bool { return forcesSulogin(a.text) }):
		return no("--force of sulogin lets root in without a password when the account has none or is locked (" + c.source + ")")
	}
	return facts.Setting{Value: "yes", Explicit: true, Source: c.source}, ""
}

// forcesSulogin reports whether an argument of sulogin has -e or --force, which can be shortened.
func forcesSulogin(arg string) bool {
	if long, ok := strings.CutPrefix(arg, "--"); ok {
		return long != "" && len(long) <= len("force") && "force"[:len(long)] == long
	}
	return strings.HasPrefix(arg, "-") && strings.Contains(arg, "e")
}
