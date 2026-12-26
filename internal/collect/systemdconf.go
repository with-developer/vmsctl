package collect

import (
	"context"
	"reflect"
	"regexp"
	"strconv"

	"github.com/with-developer/vmsctl/internal/engine"
	"github.com/with-developer/vmsctl/internal/facts"
	"github.com/with-developer/vmsctl/internal/hostfs"
)

// SystemdConf are the `systemd_conf` facts: settings of systemd's own configuration files, not of units.
type SystemdConf struct {
	// Settings are lines of a file and its drop-ins, by the name of the file and of the setting: system.CtrlAltDelBurstAction,
	// coredump.ProcessSizeMax and coredump.Storage. Of several lines the last one that systemd reads counts. A setting without a line has an empty value and explicit false.
	Settings map[string]facts.Setting `json:"settings"`
}

// systemdConfs are the files and what is read from them.
var systemdConfs = []struct {
	name, section string
	keys          []string
}{
	{"system", "Manager", []string{"CtrlAltDelBurstAction"}},
	{"coredump", "Coredump", []string{"ProcessSizeMax", "Storage"}},
}

var systemdValueRe = regexp.MustCompile(`^[A-Za-z0-9.-]{0,32}$`)

type systemdConfCollector struct{}

func (systemdConfCollector) Name() string          { return "systemd_conf" }
func (systemdConfCollector) Version() int          { return 1 }
func (systemdConfCollector) Access() engine.Access { return engine.AccessFilesystem }
func (systemdConfCollector) Type() reflect.Type    { return reflect.TypeFor[SystemdConf]() }

func (systemdConfCollector) Collect(ctx context.Context, h *hostfs.Host) (engine.Facts, error) {
	c := &SystemdConf{Settings: map[string]facts.Setting{}}
	f := engine.Facts{Value: c, Complete: true}
	u := newUnitFiles(ctx, h.FS, h.Live)
	for _, conf := range systemdConfs {
		s := &unitSettings{}
		found := map[string]facts.Setting{}
		for _, key := range conf.keys {
			found[key] = facts.Setting{Source: "no line of /etc/systemd/" + conf.name + ".conf or its drop-ins sets " + key}
		}
		for _, file := range u.systemdConf(s, conf.name+".conf") {
			data, ok := u.read(s, file)
			if !ok {
				continue
			}
			for _, l := range unitLines(data) {
				if _, known := found[l.key]; !known || l.section != conf.section {
					continue
				}
				if !systemdValueRe.MatchString(l.value) {
					l.value = facts.Invalid("a value that is not shown")
				}
				found[l.key] = facts.Setting{Value: l.value, Explicit: true, Source: file + ":" + strconv.Itoa(l.line)}
			}
		}
		f.Skipped = append(f.Skipped, s.problems...)
		for _, key := range conf.keys {
			if name := conf.name + "." + key; len(s.problems) > 0 {
				f.Unknown = append(f.Unknown, "settings."+name)
			} else {
				c.Settings[name] = found[key]
			}
		}
	}
	return f, nil
}
