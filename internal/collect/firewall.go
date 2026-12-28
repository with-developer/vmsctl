package collect

import (
	"bytes"
	"cmp"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"maps"
	mathbits "math/bits"
	"net/netip"
	"path"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/with-developer/vmsctl/internal/engine"
	"github.com/with-developer/vmsctl/internal/facts"
	"github.com/with-developer/vmsctl/internal/hostfs"
)

// Firewall are the `firewall` facts: what the configuration of the host firewalls says, where the state of the unit is not
// enough. The unit of ufw is enabled by installing the package, while the firewall is on only when /etc/ufw/ufw.conf says
// ENABLED=yes; and both ufw and firewalld can start with a configuration that accepts everything. (Whether a unit is enabled is in
// the `services` facts.)
type Firewall struct {
	Ufw Ufw `json:"ufw"`
	// Effective says what a firewall does, once it is on, with the incoming traffic that its configuration does not name:
	// "filtered", "open: <why>" when it accepts everything, or "review: <why>" when it accepts only some of it, so that a person has
	// to look. A key is absent when the firewall is not installed:
	//   - ufw: its DEFAULT_INPUT_POLICY. "open" when that is ACCEPT, or nothing that ufw can use; "review" when it is ACCEPT and an
	//     administrator added rules that deny some traffic.
	//   - firewalld: the target of its zones. "open" when the default zone, or a zone for every address, accepts everything (the
	//     target ACCEPT, which the zone trusted has); "review" when only some interfaces or large networks are in such a zone, or when
	//     some interfaces are in one that filters. Bridges on the host for its own containers and virtual machines do not count. The zone that
	//     NetworkManager gives a connection is not read.
	Effective map[string]facts.Setting `json:"effective"`
	Firewalld Firewalld                `json:"firewalld"`
}

// Firewalld is /etc/firewalld/firewalld.conf.
type Firewalld struct {
	// KeepsRules is true with CleanupOnExit=no: the rules stay loaded when firewalld stops. Otherwise it takes them away.
	KeepsRules bool `json:"keeps_rules"`
	// Settings has FirewallBackend, what firewalld makes its rules with, as the file has it; "" and not explicit without a line that firewalld can use. It is
	// absent without firewalld.
	Settings map[string]facts.Setting `json:"settings"`
}

// Ufw is /etc/ufw/ufw.conf, with /etc/default/ufw, which ufw reads before it.
type Ufw struct {
	// Present is true when /etc/ufw/ufw.conf exists.
	Present bool `json:"present"`
	// Settings has "enabled", the ENABLED of the files: "yes" or "no" (quotes do not matter); absent when they do not set it.
	Settings map[string]facts.Setting `json:"settings"`
	// Missing is a file without which ufw does not start, whatever ENABLED says: /etc/default/ufw or /etc/ufw/ufw.conf when it is not
	// there or is empty, or /usr/lib/ufw/ufw-init, the program that starts ufw and that is gone when the package was removed and its
	// configuration was not. "" when they are there, and without ufw.conf (present is false).
	Missing string `json:"missing"`
	// StartedSinceChange is true on a running host when systemd has started ufw.service, and did so after the last change of the file
	// that turns ufw on. The start of the unit loads no rules while ENABLED is "no" and leaves the unit active all the same, so an active unit alone
	// says nothing of them. `ufw enable` and `ufw reload` write the file, and do not start the unit.
	StartedSinceChange bool `json:"started_since_change"`
}

type firewallCollector struct{}

func (firewallCollector) Name() string { return "firewall" }

// Version 3 adds firewalld.keeps_rules (#689), 4 ufw.started_since_change (#711), 5 reads several assignments on a line (#733), and 6 adds
// firewalld.settings.
func (firewallCollector) Version() int          { return 6 }
func (firewallCollector) Access() engine.Access { return engine.AccessFilesystem }
func (firewallCollector) Type() reflect.Type    { return reflect.TypeFor[Firewall]() }

func (firewallCollector) Collect(ctx context.Context, h *hostfs.Host) (engine.Facts, error) {
	f := &Firewall{Ufw: Ufw{Settings: map[string]facts.Setting{}}, Effective: map[string]facts.Setting{}, Firewalld: Firewalld{Settings: map[string]facts.Setting{}}}
	out := engine.Facts{Value: f, Complete: true}
	unknown := func(field string, err error) {
		out.Unknown = append(out.Unknown, field)
		out.Skipped = append(out.Skipped, err.Error())
	}
	if err := f.Ufw.read(h.FS); err != nil {
		unknown("ufw", err)
		out.Unknown = append(out.Unknown, "effective.ufw")
	}
	if f.Ufw.Present {
		if h.Live {
			f.Ufw.StartedSinceChange = f.Ufw.startedSinceChange(h.FS)
		}
		if s, err := ufwInput(h.FS); err != nil {
			unknown("effective.ufw", err)
		} else {
			f.Effective["ufw"] = s
		}
	}
	switch s, present, err := firewalldInput(h.FS); {
	case err != nil:
		unknown("effective.firewalld", err)
	case present:
		f.Effective["firewalld"] = s
	}
	if cleanup, _, err := firewalldSetting(h.FS, "CleanupOnExit"); err != nil {
		unknown("firewalld", err)
	} else {
		f.Firewalld.KeepsRules = strings.EqualFold(cleanup, "no") || strings.EqualFold(cleanup, "false")
	}
	if installed(h.FS, []string{"/usr/sbin/firewalld", firewalldConf}) {
		s, err := firewalldBackend(ctx, h)
		if err != nil {
			unknown("firewalld.settings.FirewallBackend", err)
		} else {
			f.Firewalld.Settings["FirewallBackend"] = s
		}
	}
	return out, nil
}

// firewalldBackend reads FirewallBackend. firewalld takes nftables for a value that it does not know, which is not shown.
func firewalldBackend(ctx context.Context, h *hostfs.Host) (facts.Setting, error) {
	value, source, err := firewalldSetting(h.FS, "FirewallBackend")
	if err != nil {
		return facts.Setting{}, err
	}
	if data, err := h.FS.ReadFile(firewalldConf); err == nil && strings.ContainsFunc(strings.ReplaceAll(string(data), "\r\n", "\n"), func(c rune) bool { return c < ' ' && c != '\t' && c != '\n' }) {
		return facts.Setting{}, errors.New(firewalldConf + " has a control character, where firewalld may see the end of a line or a blank")
	}
	if !h.Image {
		units := newServiceReader(ctx, h)
		units.units()
		if problem := units.unitFiles.onlyOptions("firewalld.service", "firewalld", firewalldConf, "--nofork", "--nopid", "--debug", "--debug="); problem != "" {
			return facts.Setting{}, errors.New(problem)
		}
	}
	switch value {
	case "", "nftables", "iptables":
	default:
		value = facts.Invalid("neither nftables nor iptables")
	}
	return facts.Setting{Value: value, Explicit: value != "", Source: source}, nil
}

// What a firewall does with the incoming traffic that its configuration does not name.
const (
	inputFiltered = "filtered"
	inputOpen     = "open: "
	inputReview   = "review: "
)

// --- ufw --------------------------------------------------------------------

const (
	ufwConf     = "/etc/ufw/ufw.conf"
	ufwDefaults = "/etc/default/ufw"
)

// ufwInit is where the packages of Debian and Ubuntu, Arch and Fedora have the program that their units run.
var ufwInit = []string{"/usr/lib/ufw/ufw-init", "/lib/ufw/ufw-init", "/usr/libexec/ufw/ufw-init"}

func (u *Ufw) read(fsys hostfs.FS) error {
	if _, err := fsys.Stat(ufwConf); hostfs.IsMissing(err) {
		return nil
	}
	enabled, missing, err := ufwSetting(fsys, "ENABLED")
	if err != nil {
		return err
	}
	if u.Present, u.Missing = true, missing; missing == "" && !installed(fsys, ufwInit) {
		u.Missing = ufwInit[0]
	}
	if enabled.Explicit {
		if enabled.Value == "YES" {
			enabled.Value = "yes" // ufw knows these two spellings
		}
		u.Settings["enabled"] = enabled
	}
	return nil
}

// ufwStarted is a link that systemd makes when it starts the unit and removes when the unit stops.
const ufwStarted = "/run/systemd/units/invocation:ufw.service"

// startedSinceChange compares the times of ufwStarted and of ufw.conf, and of the file that sets ENABLED. False when they cannot be told.
func (u *Ufw) startedSinceChange(fsys hostfs.FS) bool {
	start, err := fsys.Lstat(ufwStarted)
	if err != nil {
		return false
	}
	source, _, _ := strings.Cut(u.Settings["enabled"].Source, ":")
	for _, file := range []string{ufwConf, cmp.Or(source, ufwConf)} {
		if fi, err := fsys.Stat(file); err != nil || !fi.ChangeTime.Before(start.ChangeTime) {
			return false
		}
	}
	return true
}

// ufwSetting reads a variable as ufw-init-functions gets it: from /etc/default/ufw, then ufw.conf, each run by the shell, so the
// last assignment of all counts. missing is the first file that is not there or empty: ufw does not start then. What follows anything but
// an assignment is not read: it can set the variable in ways that are not followed here, which is an error unless the next file sets it.
func ufwSetting(fsys hostfs.FS, key string) (s facts.Setting, missing string, err error) {
	var problem error
	for _, file := range []string{ufwDefaults, ufwConf} {
		data, err := fsys.ReadFile(file)
		switch {
		case hostfs.IsMissing(err) || err == nil && len(data) == 0:
			if missing == "" {
				missing = file
			}
			continue
		case err != nil:
			return facts.Setting{}, "", err
		}
		text := string(data)
	assignments:
		for pos, line := 0, 1; pos < len(text); {
			switch text[pos] {
			case '\n':
				line++
				fallthrough
			case ' ', '\t', '\r', ';':
				pos++
				continue
			case '#':
				comment, _, _ := strings.Cut(text[pos:], "\n")
				pos += len(comment)
				continue
			}
			source := fmt.Sprintf("%s:%d", file, line)
			m := shellAssignment.FindStringSubmatch(text[pos:])
			if m == nil {
				problem = fmt.Errorf("%s: more than an assignment, so what the shell makes of the file is not known", source)
				break assignments
			}
			pos += len(m[0])
			word, n := shellWord{}, 0
			if pos < len(text) && !strings.ContainsAny(text[pos:pos+1], " \t\r\n"+commandStop) {
				word, n = readShellWord(text[pos:], commandStop)
				line += strings.Count(text[pos:pos+n], "\n")
			}
			if pos += n; strings.HasPrefix(text[pos:], "\r") {
				word.text += "\r" // of a file with the line ends of Windows: part of the value to the shell
			}
			if m[1] != key {
				continue
			}
			problem = nil
			if strings.ContainsAny(word.text, "$`") {
				problem = fmt.Errorf("%s: the value of %s is computed by the shell", source, key)
			}
			s = facts.Setting{Value: word.text, Explicit: true, Source: source}
		}
	}
	if problem != nil {
		return facts.Setting{}, "", problem
	}
	return s, missing, nil
}

// shellAssignment is the start of an assignment.
var shellAssignment = regexp.MustCompile(`^(?:export[ \t]+)?([A-Za-z_][A-Za-z0-9_]*)=`)

func ufwInput(fsys hostfs.FS) (facts.Setting, error) {
	policy, missing, err := ufwSetting(fsys, "DEFAULT_INPUT_POLICY")
	switch {
	case err != nil:
		return facts.Setting{}, err
	case missing != "":
		return facts.Setting{Value: inputOpen + missing + " is missing or empty, so ufw does not start", Source: missing}, nil
	}
	s := policy
	switch policy.Value {
	case "DROP", "REJECT":
		s.Value = inputFiltered
		return s, nil
	case "ACCEPT":
	case "":
		s.Value = inputOpen + "DEFAULT_INPUT_POLICY is not set, so ufw sets no policy for incoming traffic"
		s.Source = cmp.Or(policy.Source, ufwDefaults)
		return s, nil
	default:
		s.Value = inputOpen + "DEFAULT_INPUT_POLICY is not ACCEPT, DROP or REJECT (in capitals), so ufw sets no policy for incoming traffic"
		return s, nil
	}
	const accepts = "ufw accepts incoming traffic that no rule denies (DEFAULT_INPUT_POLICY is ACCEPT)"
	for _, file := range []string{"/etc/ufw/user.rules", "/etc/ufw/user6.rules"} {
		data, err := fsys.ReadFile(file)
		switch {
		case hostfs.IsMissing(err):
			continue
		case err != nil:
			return facts.Setting{}, err
		}
		if ufwDenies.Match(data) {
			s.Value = inputReview + accepts + "; it has rules that deny some"
			return s, nil
		}
	}
	s.Value = inputOpen + accepts
	return s, nil
}

// ufwDenies matches a rule that `ufw deny` or `ufw reject` wrote for incoming traffic.
var ufwDenies = regexp.MustCompile(`(?m)^-A ufw6?-user-input .*-j (?:DROP|REJECT)\b`)

// --- firewalld ----------------------------------------------------------------

const (
	firewalldDir  = "/etc/firewalld"
	firewalldConf = firewalldDir + "/firewalld.conf"
)

// firewalldZone is what a zone file says: the target (what becomes of traffic that no element of the zone names), and what is
// bound to the zone.
type firewalldZone struct {
	file       string
	accepts    bool
	interfaces []string
	sources    []string
}

func firewalldInput(fsys hostfs.FS) (s facts.Setting, present bool, err error) {
	zoneDirs := []string{"/usr/lib/firewalld/zones", firewalldDir + "/zones"} // a later one replaces a zone of an earlier one
	for _, dir := range []string{firewalldDir, zoneDirs[0]} {
		_, err := fsys.Stat(dir)
		if err != nil && !hostfs.IsMissing(err) {
			return s, true, err
		}
		present = present || err == nil
	}
	if !present {
		return s, false, nil
	}
	name, source, err := firewalldSetting(fsys, "DefaultZone")
	if err != nil {
		return s, true, err
	}
	name = cmp.Or(name, "public")
	zones := map[string]*firewalldZone{}
	for _, dir := range zoneDirs {
		if err := readFirewalldZones(fsys, dir, zones); err != nil {
			return s, true, err
		}
	}
	zone, configured := zones[name], name
	for _, fallback := range []string{"public", "external", "block"} {
		if zone == nil { // what firewalld does with a zone that does not exist
			zone, name = zones[fallback], fallback
		}
	}
	if zone == nil {
		return s, true, fmt.Errorf("%s: no file defines the default zone of firewalld", zoneDirs[0])
	}
	s = facts.Setting{Value: inputFiltered, Explicit: true, Source: source}
	if name != configured {
		s.Source = zone.file
	}

	var bound []string // interfaces, and networks too large to be a site's own, in a zone that accepts everything
	filtered := false  // an interface is in a zone that filters
	for _, z := range slices.Sorted(maps.Keys(zones)) {
		zz := zones[z]
		if !zz.accepts {
			filtered = filtered || slices.ContainsFunc(zz.interfaces, func(i string) bool { return !hostBridge.MatchString(i) })
			continue
		}
		for _, src := range zz.sources {
			every, most := broadSource(src)
			if most {
				bound = append(bound, src+" (zone "+z+")")
			}
			if every {
				s.Value, s.Source = inputOpen+"the zone "+z+" accepts everything (its target is ACCEPT) and is for every address ("+src+")", zz.file
				return s, true, nil
			}
		}
		for _, i := range zz.interfaces {
			if !hostBridge.MatchString(i) {
				bound = append(bound, i+" (zone "+z+")")
			}
		}
	}
	switch {
	case zone.accepts && filtered:
		s.Value = inputReview + "the default zone " + name + " accepts everything (its target is ACCEPT); some interfaces are in a zone that does not"
	case zone.accepts:
		s.Value = inputOpen + "the default zone " + name + " accepts everything (its target is ACCEPT)"
	case len(bound) > 0:
		s.Value = inputReview + "everything is accepted from " + strings.Join(bound, ", ")
	}
	return s, true, nil
}

// broadSource reports whether a source of a zone (an address with a prefix length or a netmask) is every address, or more addresses than
// the largest private networks (10.0.0.0/8 and fc00::/7) have.
func broadSource(src string) (every, most bool) {
	address, mask, ok := strings.Cut(src, "/")
	ip, err := netip.ParseAddr(address)
	if !ok || err != nil {
		return false, false
	}
	bits, err := strconv.Atoi(mask)
	if m, notMask := netip.ParseAddr(mask); notMask == nil {
		bits, err = 0, nil
		for _, b := range m.AsSlice() {
			bits += mathbits.OnesCount8(b)
		}
	}
	if err != nil {
		return false, false
	}
	return bits == 0, bits > 0 && (ip.Is4() && bits < 8 || ip.Is6() && bits < 7)
}

// hostBridge matches the interfaces that container engines, Kubernetes networks and libvirt make on the host for what runs on it. The
// zone trusted is where their documentation puts them.
var hostBridge = regexp.MustCompile(`^(?:lo|(?:docker|podman|cni|nerdctl|virbr|vnet|lxcbr|lxdbr|incusbr|cbr|flannel|cali|tunl|cilium|kube-|veth|br-[0-9a-f]{12}).*)$`)

// firewalldSetting reads a key of firewalld.conf the way firewalld does: a line is a comment when it starts with "#" or ";", there are no
// comments after a value, a line with another "=" is not used, and the first value counts. value is "" without the file, or a value.
func firewalldSetting(fsys hostfs.FS, name string) (value, source string, err error) {
	data, err := fsys.ReadFile(firewalldConf)
	if err != nil && !hostfs.IsMissing(err) {
		return "", "", err
	}
	for i, line := range strings.Split(string(data), "\n") {
		key, value, ok := strings.Cut(strings.TrimSpace(line), "=")
		value = strings.TrimSpace(value)
		if ok && strings.TrimSpace(key) == name && value != "" && !strings.Contains(value, "=") {
			return value, fmt.Sprintf("%s:%d", firewalldConf, i+1), nil
		}
	}
	return "", firewalldConf, nil
}

// readFirewalldZones adds the zones of dir. A directory in /etc/firewalld/zones is one zone made of the files in it, with the
// default target whatever they say. firewalld does not start with a zone file that it cannot read.
func readFirewalldZones(fsys hostfs.FS, dir string, zones map[string]*firewalldZone) error {
	entries, err := fsys.ReadDir(dir)
	if hostfs.IsMissing(err) {
		return nil
	}
	if err != nil {
		return err
	}
	combined := map[string]*firewalldZone{}
	for _, e := range entries {
		file := path.Join(dir, path.Base(e.Path))
		if name, ok := strings.CutSuffix(path.Base(file), ".xml"); ok {
			z, err := readFirewalldZone(fsys, file)
			if err != nil {
				return err
			}
			zones[name] = z
			continue
		}
		if fi, err := fsys.Stat(file); err != nil || !fi.IsDir() || dir != firewalldDir+"/zones" {
			continue
		}
		parts := map[string]*firewalldZone{}
		if err := readFirewalldZones(fsys, file, parts); err != nil {
			return err
		}
		all := &firewalldZone{file: file}
		for _, part := range slices.Sorted(maps.Keys(parts)) {
			all.interfaces = append(all.interfaces, parts[part].interfaces...)
			all.sources = append(all.sources, parts[part].sources...)
		}
		if len(parts) > 0 {
			combined[path.Base(file)] = all
		}
	}
	maps.Copy(zones, combined)
	return nil
}

func readFirewalldZone(fsys hostfs.FS, file string) (*firewalldZone, error) {
	data, err := fsys.ReadFile(file)
	if err != nil {
		return nil, err
	}
	var doc struct {
		XMLName    xml.Name `xml:"zone"`
		Target     string   `xml:"target,attr"`
		Interfaces []struct {
			Name string `xml:"name,attr"`
		} `xml:"interface"`
		Sources []struct {
			Address string `xml:"address,attr"`
		} `xml:"source"`
	}
	dec := xml.NewDecoder(bytes.NewReader(data))
	if err := dec.Decode(&doc); err != nil {
		return nil, fmt.Errorf("%s: not a zone of firewalld", file) // without the text of the file
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) && err != nil {
		return nil, fmt.Errorf("%s: not a zone of firewalld", file)
	}
	z := &firewalldZone{file: file, accepts: doc.Target == "ACCEPT"}
	for _, i := range doc.Interfaces {
		z.interfaces = append(z.interfaces, i.Name)
	}
	for _, s := range doc.Sources {
		z.sources = append(z.sources, s.Address)
	}
	return z, nil
}
