package collect

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/with-developer/vmsctl/internal/engine"
	"github.com/with-developer/vmsctl/internal/facts"
	"github.com/with-developer/vmsctl/internal/hostfs"
)

// Boot are the `boot` facts: the arguments that the kernel is started with, now and at the next boot, and whether the processor can keep data
// from being run. Only these arguments are looked at, as others can hold secrets, such as the password of an iSCSI disk: audit,
// audit_backlog_limit, init_on_free, noexec, page_poison, pti, systemd.confirm_spawn and vsyscall.
type Boot struct {
	// Arguments has for each argument (such as audit) what follows the = in every place that decides it: the running kernel (on a running host), each entry of
	// the boot menu, and the file that the entry of the next installed kernel is made from, when there is one. The entries are those of the Boot Loader
	// Specification (/boot/loader/entries), rescue entries included, and those written into grub.cfg. Of two arguments with one name in a place the last one counts. When the places do not
	// agree, the value has all of theirs ("1 and not set"), and the source says which is where. "not set" is an argument that is not there, "no value" one without a
	// =. pti is "on with nopti or mitigations=off" when one of these is beside it, as some kernels turn it off then. In the name of an entry, * stands for the ID of the machine.
	Arguments map[string]facts.Setting `json:"arguments"`
	// GrubDefaults says the same of /etc/default/grub: GRUB_CMDLINE_LINUX with GRUB_CMDLINE_LINUX_DEFAULT after it, from which grub2-mkconfig makes the
	// arguments.
	GrubDefaults map[string]facts.Setting `json:"grub_defaults"`
	// Processor has "nx" of a running host: "yes" when every processor has the feature that keeps data from being run as code, or is not of a kind
	// (x86) that can lack it.
	Processor map[string]facts.Setting `json:"processor"`
}

// bootArguments are the arguments that the facts have, with _ for -, as the kernel takes them for the same.
var bootArguments = []string{
	"audit", "audit_backlog_limit", "init_on_free", "noexec", "page_poison", pageTableIsolation, confirmSpawn, "vsyscall",
}

// pageTableIsolation is on with pti=on. In some kernels nopti or mitigations=off in the same line turns it off again.
const pageTableIsolation = "pti"

// These say how SELinux and AppArmor start. They are for the `mac` facts, and not among those of `boot`.
const (
	selinuxOn        = "selinux"
	selinuxEnforcing = "enforcing"
	apparmorOn       = "apparmor"         // also for apparmor.enabled, which sets the same: "0" or "1"
	apparmorMode     = "apparmor.mode"    // what all profiles are in
	apparmorEnabled  = "apparmor.enabled" // a parameter of the module
	apparmorMasked   = "systemd.mask"     // with apparmor.service, the unit that loads the profiles
	bootConfig       = "bootconfig"       // the initramfs has more arguments
	notKnownWhich    = "?"                // stands for arguments that nobody knows
	// The security modules that the kernel starts, and the one of the large modules, which counts only without the list.
	securityModules = "lsm"
	securityModule  = "security"
)

// confirmSpawn is the argument of systemd that asks at the console before each program is started. With "rd." before it, it is for the initramfs.
const confirmSpawn = "systemd.confirm_spawn"

const (
	grubDefaults    = "/etc/default/grub"
	bootMaxEntries  = 1000
	notSet          = "not set"
	noValue         = "no value"
	bootMaxVariable = 64 << 10 // of an entry with its variables filled in, and of a value of /etc/default/grub
	bootMaxLines    = 100      // of a value of /etc/default/grub, and of a command of grub.cfg
	bootMaxWays     = 8        // values that a grub.cfg gives a variable in different places
)

var (
	// blsDirs are where the entries of the Boot Loader Specification are: grubby and GRUB read the first.
	blsDirs = []string{"/boot/loader/entries", "/boot/efi/loader/entries", "/efi/loader/entries"}
	// ukiDirs have unified kernel images, whose arguments are inside of the program.
	ukiDirs = []string{"/boot/efi/EFI/Linux", "/boot/EFI/Linux", "/efi/EFI/Linux"}
	// kernelProgramRe is a program of the firmware elsewhere that is a kernel by its name, such as EFI/ubuntu/kernel.efi-6.8.0-31-generic, and no boot loader.
	kernelProgramRe = regexp.MustCompile(`(?i)/(?:linux/[^/]*|[^/]*(?:linux|kernel|uki)[^/]*)\.efi(?:[^a-z/][^/]*)?$`)
	// grubElsewhere are files that a grub.cfg reads and that do not matter here: the menu of snapper, whose entries start older states of the system, and what
	// Fedora CoreOS has until its first start.
	grubElsewhere = []string{"/.snapshots/grub-snapshot.cfg", "/ignition.firstboot"}
	// newKernelFiles are read by kernel-install for the entry of a kernel that is installed, the first that exists. Without one it takes the
	// arguments of the running kernel.
	newKernelFiles = []string{"/etc/kernel/cmdline", "/usr/lib/kernel/cmdline"}

	bootValueRe    = regexp.MustCompile(`^[A-Za-z0-9_.,:/+-]{0,64}$`)
	grubVariableRe = regexp.MustCompile(`\$(?:([A-Za-z_][A-Za-z0-9_]*)|\{([A-Za-z_][A-Za-z0-9_]*)\})`)
	grubSetRe      = regexp.MustCompile(`^(?:set\s+)?([A-Za-z_][A-Za-z0-9_]*)=(.*)$`)
	grubOddRe      = regexp.MustCompile(`(?:--set(?:=|\s+)(?:[0-9]+:)?|\bread\s+|^for\s+)([A-Za-z_][A-Za-z0-9_]*)`)
	grubLinuxRe    = regexp.MustCompile(`^(?:linux(?:16|efi)?|module2?(?:\s+--\S+)*)\s+(\S+)(.*)$`) // Xen starts the kernel as a module
	grubReadsRe    = regexp.MustCompile(`^(?:\.|(?:[a-z]+_)*(?:source|configfile)|load_env)\s`)
)

type bootCollector struct{}

func (bootCollector) Name() string { return "boot" }

// Version 2 reads the entries of systemd-boot as it does, the kernels that Xen starts and the custom.cfg beside a grub.cfg in the EFI system partition, and says when
// the arguments are in a file that it does not read (#830).
func (bootCollector) Version() int          { return 2 }
func (bootCollector) Access() engine.Access { return engine.AccessFilesystem }
func (bootCollector) Type() reflect.Type    { return reflect.TypeFor[Boot]() }

func (bootCollector) Collect(_ context.Context, h *hostfs.Host) (engine.Facts, error) {
	b := &Boot{Arguments: map[string]facts.Setting{}, GrubDefaults: map[string]facts.Setting{}, Processor: map[string]facts.Setting{}}
	f := engine.Facts{Value: b, Complete: true}
	if h.Image { // it has no kernel of its own
		return f, nil
	}
	var places bootPlaces
	if h.Live {
		if data, err := h.FS.ReadFile("/proc/cmdline"); err != nil {
			places.problem(err)
		} else {
			places.add("/proc/cmdline", kernelArguments(string(data), false))
		}
		if nx, err := processorNX(h.FS); err != nil {
			f.Unknown, f.Skipped = append(f.Unknown, "processor.nx"), append(f.Skipped, err.Error())
		} else {
			b.Processor["nx"] = nx
		}
	}

	r := &bootReader{fsys: h.FS}
	r.read()
	places.problems = append(places.problems, r.problems...)
	for _, e := range r.entries {
		places.add(e.source, r.arguments(e)...)
	}
	for _, file := range newKernelFiles {
		data, err := h.FS.ReadFile(file)
		if hostfs.IsMissing(err) {
			continue
		}
		if err != nil {
			places.problem(err)
		} else {
			places.add(file, r.arguments(bootEntry{options: []string{string(data)}})...)
		}
		break
	}

	var defaults bootPlaces
	if line, source, err := grubDefaultArguments(h.FS); err != nil {
		defaults.problem(err)
	} else {
		defaults.add(source, r.arguments(bootEntry{options: []string{line}})...)
	}

	for _, part := range []struct {
		field  string
		places *bootPlaces
		values map[string]facts.Setting
	}{{"arguments", &places, b.Arguments}, {"grub_defaults", &defaults, b.GrubDefaults}} {
		f.Skipped = append(f.Skipped, part.places.problems...)
		for _, name := range bootArguments {
			s, why := part.places.sum(name)
			if why != "" && !slices.Contains(f.Skipped, why) {
				f.Skipped = append(f.Skipped, why)
			}
			if why != "" || len(part.places.problems) > 0 {
				f.Unknown = append(f.Unknown, part.field+"."+name)
				continue
			}
			part.values[name] = s
		}
	}
	if !h.Live { // the last of the reasons, as those before are about the arguments
		f.Unknown = append(f.Unknown, "processor.nx")
		f.Skipped = append(f.Skipped, "whether the processor has the feature NX is not known: only a running host tells")
	}
	return f, nil
}

// bootPlaces are the places that decide the arguments of the kernel.
type bootPlaces struct {
	places []bootPlace
	// problems are why there may be others.
	problems []string
}

type bootPlace struct {
	source string
	// said are the arguments. There are several when what the place says is not certain: GRUB fills in variables.
	said []map[string]string
}

func (p *bootPlaces) problem(err error) { p.problems = append(p.problems, err.Error()) }

func (p *bootPlaces) add(source string, said ...map[string]string) {
	p.places = append(p.places, bootPlace{source, said})
}

// sum puts together what all places say of an argument. unknown says why that is not certain.
func (p *bootPlaces) sum(name string) (s facts.Setting, unknown string) {
	var values []string
	sources := map[string][]string{}
	for _, place := range p.places {
		value, ok := place.said[0][name]
		for _, other := range place.said[1:] {
			if v, set := other[name]; v != value || set != ok {
				return s, place.source + ": what a variable of GRUB in the arguments stands for is not known"
			}
		}
		if !ok {
			value = notSet
		}
		if !slices.Contains(values, value) {
			if len(values) >= maxDistinct {
				value = "others"
			}
			if !slices.Contains(values, value) {
				values = append(values, value)
			}
		}
		sources[value] = append(sources[value], place.source)
	}
	s = facts.Setting{Value: strings.Join(values, " and "), Explicit: len(values) > 1 || !slices.Contains(values, notSet)}
	for i, value := range values {
		if i > 0 {
			s.Source += "; "
		}
		if len(values) > 1 {
			s.Source += value + " in "
		}
		s.Source += namedLines(sources[value])
	}
	return s, ""
}

// kernelArguments finds the arguments of bootArguments, and those of SELinux and AppArmor, in a command line. The last of two arguments with a name counts, and what follows
// "--" is for the first process and not for the kernel, but systemd reads it too. grub says that GRUB has yet to read the line.
func kernelArguments(line string, grub bool) map[string]string {
	out := map[string]string{}
	forInit, noIsolation := false, false
	for _, word := range bootWords(line, grub) {
		if word == "--" {
			forInit = true
			continue
		}
		name, value, ok := strings.Cut(word, "=")
		if name = strings.ReplaceAll(name, "-", "_"); name == "rd."+confirmSpawn {
			name = confirmSpawn
		}
		noIsolation = noIsolation || name == "nopti" || name == "mitigations" && strings.HasPrefix(value, "off")
		switch {
		case name == selinuxEnforcing: // libselinux, which the first process loads the policy with, looks for the first one in the whole line
			if _, found := out[name]; ok && !found {
				if _, raw, _ := strings.Cut(line, selinuxEnforcing+"="); !grub && strings.HasPrefix(raw, `"`) {
					value = "" // the kernel leaves the quotes in /proc/cmdline, and what starts with one is no number
				}
				out[name] = value
			}
			continue
		case name == selinuxOn || name == apparmorOn:
			if on := kernelSwitch(value); on != "" && !forInit {
				out[name] = on
			}
			continue
		case name == apparmorEnabled: // kstrtobool looks at the start of the word; some versions pass over "t" and "e", which count as none here, and over "f" and "d"
			if on := strings.ToLower(value); ok && !forInit {
				switch {
				case strings.HasPrefix(on, "y"), strings.HasPrefix(on, "1"), strings.HasPrefix(on, "on"):
					out[apparmorOn] = "1"
				case strings.HasPrefix(on, "n"), strings.HasPrefix(on, "0"), strings.HasPrefix(on, "of"), strings.HasPrefix(on, "f"), strings.HasPrefix(on, "d"):
					out[apparmorOn] = "0"
				}
			}
			continue
		case name == bootConfig:
			if !forInit {
				out[name] = value
			}
			continue
		case name == apparmorMode:
			if !forInit && slices.Contains([]string{"enforce", "complain", "kill", "unconfined"}, value) { // the kernel passes over what it does not know
				out[name] = value
			}
			continue
		case name == apparmorMasked: // several can be there, and systemd reads the whole line
			if value == "apparmor.service" || value == "apparmor" {
				out[name] = ""
			}
			continue
		case name == securityModules || name == securityModule:
			if ok && !forInit {
				out[name] = value
			}
			continue
		case !slices.Contains(bootArguments, name) || forInit && name != confirmSpawn:
			continue
		case !ok:
			value = noValue
		case !bootValueRe.MatchString(value):
			value = facts.Invalid("a value that is not shown")
		}
		out[name] = value
	}
	if value, ok := out[pageTableIsolation]; ok && noIsolation {
		out[pageTableIsolation] = value + " with nopti or mitigations=off"
	}
	return out
}

// kernelNumberRe is a number to kstrtoul of the kernel, which knows no 0b, 0o or underscore, as strconv does, but a plus.
var kernelNumberRe = regexp.MustCompile(`^\+?(0[xX][0-9a-fA-F]+|0[0-7]*|[1-9][0-9]*)$`)

// kernelSwitch is "0" or "1" for an argument that is a number, and "" for what the kernel passes over.
func kernelSwitch(value string) string {
	m := kernelNumberRe.FindStringSubmatch(value)
	if m == nil {
		return ""
	}
	switch n, err := strconv.ParseUint(m[1], 0, 64); {
	case err != nil:
		return ""
	case n == 0:
		return "0"
	}
	return "1"
}

// bootWords splits a command line. The kernel knows double quotes, and GRUB, which reads the line before it, single quotes and backslashes too. The words have
// none of them: no value that a check asks for has one.
func bootWords(line string, grub bool) (words []string) {
	var word strings.Builder
	var quote byte
	started := false
	for i := 0; i < len(line); i++ {
		switch c := line[i]; {
		case quote == 0 && isASCIISpaceRune(rune(c)):
			if started {
				words = append(words, word.String())
			}
			word.Reset()
			started = false
			continue
		case grub && c == '\\' && quote != '\'' && i+1 < len(line):
			i++
			word.WriteByte(line[i])
		case c == quote:
			quote = 0
		case quote == 0 && (c == '"' || grub && c == '\''):
			quote = c
		default:
			word.WriteByte(c)
		}
		started = true
	}
	if started {
		words = append(words, word.String())
	}
	return words
}

// grubCommands splits a line of a script of GRUB into its commands, without the words of the shell that come before a command. comment reports whether the line
// ends in a comment, which is left out.
func grubCommands(line string) (commands []string, comment bool) {
	var quote byte
	start, wordStart := 0, true
	end := func(i int) {
		text := strings.TrimSpace(line[start:i])
		for {
			word, rest := cutBlank(text)
			if !slices.Contains([]string{"if", "then", "elif", "else", "while", "until", "do", "!"}, word) {
				break
			}
			text = rest
		}
		if text != "" {
			commands = append(commands, text)
		}
		start = i + 1
	}
	for i := 0; i < len(line); i++ {
		c := line[i]
		first := wordStart
		wordStart = quote == 0 && (isASCIISpaceRune(rune(c)) || strings.IndexByte(";|&<>", c) >= 0)
		switch {
		case c == '\\' && quote != '\'':
			i++
		case c == quote:
			quote = 0
		case quote != 0:
		case c == '"' || c == '\'':
			quote = c
		case c == '#' && first:
			end(i)
			return commands, true
		case strings.IndexByte(";|&<>", c) >= 0:
			end(i)
		case (c == '{' || c == '}') && first && (i+1 == len(line) || strings.IndexByte(" \t;|&", line[i+1]) >= 0):
			end(i)
			wordStart = true
		}
	}
	end(len(line))
	return commands, false
}

// machineIDRe is the ID of the machine at the start of the name of an entry. It is not to be told to others (machine-id(5)).
var machineIDRe = regexp.MustCompile(`/[0-9a-f]{32}-`)

func withoutMachineID(s string) string { return machineIDRe.ReplaceAllString(s, "/*-") }

// bootEntry is an entry of the boot menu.
type bootEntry struct {
	source string
	// kernel is the file of the kernel, as the entry names it.
	kernel string
	// options are the arguments; more than one when the programs that read the entry do not agree.
	options []string
	// plain says that no GRUB reads the entry: the kernel gets the options as they are. unsure says that this is not certain.
	plain, unsure bool
}

type bootReader struct {
	fsys     hostfs.FS
	entries  []bootEntry
	problems []string // why there may be others
	none     bool     // there is no boot menu, as where /boot is a file system that is not mounted; problems says so too
	// environment are the variables of grubenv, and config those that a grub.cfg sets.
	environment map[string]string
	config      map[string][]string
	odd         map[string]bool // variables that a command sets to something else
	// lost says that there is a grubenv in a file system that is not mounted.
	lost bool
	// scripts are the files of GRUB that were read, or are to be, and sourced those that they name.
	scripts map[string]bool
	sourced []string
	// bls says that a script has the command of GRUB that reads the entries in /boot.
	bls bool
}

func (r *bootReader) read() {
	r.environment, r.config, r.odd = map[string]string{}, map[string][]string{}, map[string]bool{}
	r.scripts = map[string]bool{}
	for _, dir := range blsDirs {
		files, err := r.names(dir, ".conf")
		if err != nil {
			r.problem(err)
		}
		for _, file := range files {
			data, err := r.fsys.ReadFile(file)
			if err != nil {
				r.problem(err)
				continue
			}
			e, ok, why := blsEntry(withoutMachineID(file), data)
			if why != "" {
				r.problems = append(r.problems, why)
			} else if ok {
				e.plain = dir != blsDirs[0] // GRUB looks in /boot
				r.entries = append(r.entries, e)
			}
		}
	}
	for _, dir := range ukiDirs {
		files, err := r.names(dir, ".efi")
		if err != nil {
			r.problem(err)
		}
		if len(files) > 0 {
			r.problems = append(r.problems, withoutMachineID(files[0])+" is a unified kernel image: vmsctl does not read the arguments in it")
		}
	}

	configs := []string{"/boot/grub2/grub.cfg", "/boot/grub2/custom.cfg"}
	for i, dir := range ukiDirs {
		vendors, err := r.names(path.Dir(dir), "")
		if err != nil {
			r.problem(err)
		}
		found := vendors
		for _, vendor := range vendors {
			if i == 0 {
				configs = append(configs, path.Join(vendor, "grub.cfg"), path.Join(vendor, "custom.cfg"))
			}
			programs, err := r.names(vendor, "")
			if err != nil {
				r.problem(err)
			}
			if !slices.Contains(ukiDirs, vendor) {
				found = append(found, programs...)
			}
		}
		if at := slices.IndexFunc(found, kernelProgram); at >= 0 {
			r.problems = append(r.problems, withoutAnyMachineID(found[at])+" is a kernel that the firmware starts: vmsctl does not read its arguments")
		}
	}
	entries := len(r.entries)
	if r.grubConfigs(configs); !r.bls { // systemd-boot, or a GRUB with its grub.cfg in an EFI system partition that is not mounted
		_, err := r.fsys.Lstat("/boot/grub2")
		for i := range r.entries[:entries] {
			e := &r.entries[i]
			e.plain, e.unsure = true, !e.plain && !hostfs.IsMissing(err)
		}
	}
	r.grubEnvironment("/boot/grub2/grubenv")

	if r.none = len(r.entries) == 0 && len(r.problems) == 0; r.none {
		r.problems = append(r.problems, "no entry of a boot menu was found in "+blsDirs[0]+" or "+configs[0])
	}
}

func (r *bootReader) problem(err error) {
	r.problems = append(r.problems, withoutAnyMachineID(err.Error()))
}

// environmentBlock is the variable that says where on the disk more variables are.
const environmentBlock = "env_block"

// grubEnvironment reads the variables of a grubenv.
func (r *bootReader) grubEnvironment(file string) {
	data, err := r.fsys.ReadFile(file)
	if err != nil && !hostfs.IsMissing(err) {
		r.problem(err)
	}
	if err != nil {
		if _, linkErr := r.fsys.Lstat(file); linkErr == nil { // a link into the EFI system partition
			r.lost = true
		}
	}
	for line := range bytes.Lines(data) {
		if name, value, ok := strings.Cut(strings.TrimRight(string(line), "\n"), "="); ok && line[0] != '#' {
			value = strings.ReplaceAll(value, `\`, "")
			if other, ok := r.environment[name]; ok && other != value { // in another grubenv
				r.odd[name] = true
			}
			r.environment[name] = value
		}
	}
	if r.environment[environmentBlock] != "" { // GRUB has the variables in a place of the disk that no file has
		r.lost, r.environment = true, map[string]string{}
	}
}

// names returns the files of a directory whose name ends in suffix, none when there is no such directory.
func (r *bootReader) names(dir, suffix string) ([]string, error) {
	entries, err := r.fsys.ReadDir(dir)
	if err != nil {
		if hostfs.IsMissing(err) {
			return nil, nil
		}
		return nil, err
	}
	var out []string
	for _, e := range entries {
		if name := strings.ToLower(e.Name()); strings.HasSuffix(name, suffix) && name[0] != '.' {
			out = append(out, e.Path)
		}
	}
	if len(out) > bootMaxEntries {
		return out[:bootMaxEntries], &fs.PathError{Op: "read", Path: dir, Err: errors.New("too many files")}
	}
	return out, nil
}

// blsEntry reads an entry of the Boot Loader Specification. ok is false for one that starts no kernel with arguments (efi). problem says that GRUB (blscfg of
// GRUB 2.06 in RHEL 9) reads the entry differently from the specification, and so from grubby: it ends a key at the first space of the line, at a tab only
// when there is none, and reads nothing after a line without a value, such as an empty one.
func blsEntry(file string, data []byte) (e bootEntry, ok bool, problem string) {
	var options []string
	n, at, end, more := 0, 0, 0, ""
	for line := range bytes.Lines(data) {
		n++
		text := strings.TrimLeft(strings.TrimRight(string(line), "\r\n"), " \t")
		key, value := strings.TrimSpace(text), ""
		if i := strings.IndexFunc(key, unicode.IsSpace); i > 0 {
			key, value = key[:i], strings.TrimSpace(key[i:])
		}
		i := strings.IndexByte(text, ' ')
		if i < 0 {
			i = strings.IndexByte(text, '\t')
		}
		if key == "uki" || key == "uki-url" || key == "efi" && kernelProgram("/"+value) {
			return e, false, file + ":" + strconv.Itoa(n) + ": the entry starts a unified kernel image: vmsctl does not read the arguments in it"
		}
		if end == 0 && !strings.HasPrefix(text, "#") && (i < 0 || i == len(text)-1) {
			end = n
		}
		if key != "options" && key != "linux" {
			continue
		}
		if end > 0 || text[:i] != key {
			return e, false, file + ":" + strconv.Itoa(cmp.Or(end, n)) + ": GRUB and grubby do not read this entry in the same way"
		}
		if key == "options" {
			options, at = append(options, value), cmp.Or(at, n)
		} else if !ok {
			e.kernel, more = cutBlank(value) // GRUB makes a command of it: what follows the name of the kernel are arguments
			ok = true
		}
	}
	e.source = file
	switch len(options) {
	case 0:
		e.options = []string{"$default_kernelopts"} // GRUB takes the variable then
	case 1:
		e.source, e.options = file+":"+strconv.Itoa(at), options
	default: // GRUB takes the first line, and the specification and grubby all of them
		e.source, e.options = file+":"+strconv.Itoa(at), []string{options[0], strings.Join(options, " ")}
	}
	for i := range e.options {
		e.options[i] = strings.TrimSpace(more + " " + e.options[i])
	}
	return e, ok || len(options) > 0, ""
}

func kernelProgram(file string) bool {
	return kernelProgramRe.MatchString(file) && !strings.Contains(strings.ToLower(path.Base(file)), "syslinux")
}

// grubConfigs reads scripts of GRUB, and the others that they name, each once.
func (r *bootReader) grubConfigs(files []string) {
	for i := 0; i < len(files); i++ { // it grows
		file := files[i]
		if r.scripts[file] {
			continue
		}
		if r.scripts[file] = true; len(r.scripts) > bootMaxEntries {
			r.problems = append(r.problems, "GRUB reads too many files")
			break
		}
		data, err := readBig(r.fsys, file)
		switch {
		case err == nil:
			r.grubConfig(file, data)
			files, r.sourced = append(files, r.sourced...), nil
		case !hostfs.IsMissing(err):
			r.problem(err)
		default:
			if _, err := r.fsys.Lstat(file); err == nil {
				r.problems = append(r.problems, withoutAnyMachineID(file)+" is a link to a file that is not there")
			}
		}
	}
}

// grubPrefixRe is the directory of GRUB at the start of the name of a file.
var grubPrefixRe = regexp.MustCompile(`^\$(?:prefix|\{prefix\}|config_directory|\{config_directory\})/`)

// grubRootRe is the disk that GRUB takes for a name without one.
var grubRootRe = regexp.MustCompile(`^\(\$(?:root|\{root\})\)`)

// grubOwnPrefixRe is what the grub.cfg in an EFI system partition sets prefix to, before it goes on with the one in /boot.
var grubOwnPrefixRe = regexp.MustCompile(`^(?:\(\$[^)]*\))?/(?:.*/)?grub2?$`)

// follow looks for the file that a command of a script in dir reads, and has it read too. It reports false when what the file has stays unknown.
func (r *bootReader) follow(dir string, words []string) bool {
	command, name := words[0], ""
	if !slices.Contains([]string{"source", ".", "configfile", "load_env"}, command) { // a menu in another format
		return false
	}
	for i, word := range words[1:] {
		switch {
		case command != "load_env":
			name = cmp.Or(name, word)
		case (word == "-f" || word == "--file") && i+2 < len(words):
			name = words[i+2]
		case strings.HasPrefix(word, "--file="), strings.HasPrefix(word, "-f") && word != "-f":
			name = strings.TrimPrefix(strings.TrimPrefix(word, "--file="), "-f")
		}
	}
	if name == "" || slices.Contains(grubElsewhere, name) { // load_env alone reads grubenv
		return true
	}
	if command == "load_env" && strings.Trim(name, "${}") == environmentBlock { // in each grub.cfg of newer versions: grubEnvironment looks whether it is set
		return true
	}
	own := []string{"/boot/grub2", "/boot/grub"}
	prefix := grubPrefixRe.FindString(name)
	rest := grubRootRe.ReplaceAllString(strings.TrimPrefix(name, prefix), "")
	dirs := []string{"/", "/boot", "/boot/efi"} // file systems that can be the root of GRUB
	if prefix != "" {
		dirs = append(own, dir)
	}
	if strings.ContainsAny(rest, "$()") || prefix == "" && !strings.HasPrefix(rest, "/") ||
		prefix != "" && slices.ContainsFunc(r.config["prefix"], func(value string) bool { return !grubOwnPrefixRe.MatchString(value) }) {
		return false
	}
	found := prefix != "" // what is not in the directory of GRUB is not read
	for _, dir := range dirs {
		file := path.Join(dir, rest)
		base := path.Base(file)
		if prefix != "" && base == "user.cfg" { // a password
			return true
		}
		if slices.Contains(own, path.Dir(file)) && slices.Contains([]string{"grub.cfg", "custom.cfg", "grubenv"}, base) { // read anyway
			found = true
			continue
		}
		if _, err := r.fsys.Lstat(file); hostfs.IsMissing(err) {
			continue
		}
		found = true
		switch {
		case command != "load_env":
			r.sourced = append(r.sourced, file)
		case base == "grubenv":
			r.grubEnvironment(file)
		default:
			return false
		}
	}
	return found
}

// grubConfig looks in a grub.cfg for entries that are written there and for variables. Other parts of the file, which can have the hash of a password,
// are passed over. The entries of os-prober are those of other systems on the disks.
func (r *bootReader) grubConfig(file string, data []byte) {
	dir, other := path.Dir(file), false
	file = withoutAnyMachineID(file)
	n, start, before := 0, 0, ""
	for line := range bytes.Lines(data) {
		n++
		if before == "" {
			start = n
		}
		text := before + strings.TrimRight(string(line), "\r\n")
		commands, comment := grubCommands(text)
		if next, ok := strings.CutSuffix(text, `\`); ok && !comment && n-start < bootMaxLines {
			before = next
			continue
		}
		before = ""
		if section, ok := strings.CutPrefix(text, "### BEGIN "); ok {
			other = strings.Contains(section, "os-prober")
			continue
		}
		if strings.HasPrefix(text, "### END ") {
			other = false
			continue
		}
		for _, command := range commands {
			for _, m := range grubOddRe.FindAllStringSubmatch(command, -1) {
				r.odd[m[1]] = true
			}
			if m := grubSetRe.FindStringSubmatch(command); m != nil {
				value := strings.Join(bootWords(m[2], true), " ")
				if !slices.Contains(r.config[m[1]], value) && len(r.config[m[1]]) <= bootMaxWays {
					r.config[m[1]] = append(r.config[m[1]], value)
				}
			}
			if word, _ := cutBlank(command); word == "blscfg" {
				r.bls = true
			}
			if grubReadsRe.MatchString(command) && !other && !r.follow(dir, bootWords(command, true)) {
				r.problems = append(r.problems, file+":"+strconv.Itoa(start)+": GRUB reads another file here, which vmsctl does not")
			}
			if m := grubLinuxRe.FindStringSubmatch(command); m != nil && !other && !strings.Contains(m[1], "memtest") &&
				(command[0] == 'l' || strings.HasPrefix(path.Base(m[1]), "vmlinuz")) {
				r.entries = append(r.entries, bootEntry{source: file + ":" + strconv.Itoa(start), kernel: m[1], options: []string{m[2]}})
			}
		}
	}
}

// arguments fills in the variables of an entry and returns what it says, in each way that is possible. GRUB reads grubenv first, and grub.cfg can set
// a variable after that; kernelopts is set there only when grubenv does not have it.
func (r *bootReader) arguments(e bootEntry) (out []map[string]string) {
	if e.plain {
		options := e.options[len(e.options)-1] // all lines of them
		variables := grubVariableRe.MatchString(options) // which only GRUB has
		if !e.unsure || !variables {
			out = append(out, kernelArguments(options, false))
		}
		if !e.unsure && !variables {
			return out
		}
	}
	for _, options := range e.options {
		ways := 1 // grubenv first, and then each value of a variable that a grub.cfg sets more than once
		for way := 0; way <= ways; way++ {
			unknown, size, several := len(options) > bootMaxVariable, 0, ""
			value := func(name string) string {
				v, ok := r.environment[name]
				if set := r.config[name]; len(set) > 0 && (!ok || way > 0 && name != "kernelopts" || name == "kernelopts" && v == "") {
					if len(set) > 1 {
						ways = max(ways, len(set))
						unknown = unknown || len(set) > bootMaxWays || several != "" && several != name // too many ways
						several = name
					}
					v, ok = set[min(max(way-1, 0), len(set)-1)], true
				}
				size += len(v)
				unknown = unknown || r.odd[name] || r.lost && (name == "kernelopts" || !ok) || !ok && name == "kernelopts" || size > bootMaxVariable // GRUB makes nothing of another one that is not set
				if unknown {
					return ""
				}
				return v
			}
			text := ""
			if commands, _ := grubCommands(options); len(commands) > 0 {
				text = commands[0] // GRUB makes a command of the options, which ends at a comment
			}
			for range 3 { // a variable in the value of one
				text = grubVariableRe.ReplaceAllStringFunc(text, func(s string) string { return value(strings.Trim(s, "${}")) })
			}
			if unknown || grubVariableRe.MatchString(text) {
				anything := map[string]string{} // nothing is the same in it and in an empty one
				for _, name := range bootArguments {
					anything[name] = ""
				}
				return []map[string]string{{notKnownWhich: ""}, anything}
			}
			out = append(out, kernelArguments(text, true))
		}
	}
	return out
}

// grubAssignRe is a line of /etc/default/grub, which is a script of the shell that other programs read.
var grubAssignRe = regexp.MustCompile(`^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)(\+?)=(.*)$`)

// grubDefaultArguments returns the arguments that /etc/default/grub sets for the entries of grub2-mkconfig. A script that does more than setting variables to
// words is an error, when that can matter.
func grubDefaultArguments(fsys hostfs.FS) (line, source string, err error) {
	data, err := fsys.ReadFile(grubDefaults)
	if hostfs.IsMissing(err) {
		return "", "there is no " + grubDefaults, nil
	}
	if err != nil {
		return "", "", err
	}
	odd := func(n int) error {
		return undecided(grubDefaults + ":" + strconv.Itoa(n) + ": this line does more than vmsctl follows")
	}
	const own, normal = "GRUB_CMDLINE_LINUX", "GRUB_CMDLINE_LINUX_DEFAULT"
	values, at := map[string]string{}, map[string]string{}
	unknown := map[string]bool{} // variables whose value is the output of a command
	lines := strings.Split(string(data), "\n")
	for i := 0; i < len(lines); i++ {
		n := i + 1
		if t := strings.TrimSpace(lines[i]); t == "" || t[0] == '#' {
			continue
		}
		m := grubAssignRe.FindStringSubmatch(lines[i])
		if m == nil {
			return "", "", odd(n)
		}
		name, rest := m[1], m[3]
		if name != own && name != normal && grubCommandRe.MatchString(rest) && !strings.Contains(rest, own) { // GRUB_DISTRIBUTOR, in every file
			unknown[name] = true
			continue
		}
		value, ok := grubWord(rest, values, unknown)
		for ; !ok && i+1 < min(len(lines), n+bootMaxLines); value, ok = grubWord(rest, values, unknown) { // a value over several lines
			i++
			rest += "\n" + lines[i]
		}
		if !ok {
			return "", "", odd(n)
		}
		if m[2] == "+" {
			value = values[name] + value
		}
		if len(value) > bootMaxVariable {
			return "", "", odd(n)
		}
		values[name], at[name] = value, grubDefaults+":"+strconv.Itoa(n)
		if m[2] == "" {
			delete(unknown, name)
		}
	}
	sources := slices.DeleteFunc([]string{at[own], at[normal]}, func(s string) bool { return s == "" })
	if len(sources) == 0 {
		return "", grubDefaults + " without " + own, nil
	}
	return values[own] + " " + values[normal], strings.Join(sources, ", "), nil
}

var (
	// grubCommandRe is a value in double quotes that is, or has, the output of a command.
	grubCommandRe = regexp.MustCompile("^\"[^\"`\\\\]*(?:\\$\\([^\"`\\\\)]*\\)|`[^\"`\\\\]*`)[^\"`\\\\]*\"\\s*$")
	// shellVariableRe is a variable, or ${NAME:+word}, which tuned uses in its lines.
	shellVariableRe = regexp.MustCompile(`^\$(?:([A-Za-z_][A-Za-z0-9_]*)|\{([A-Za-z_][A-Za-z0-9_]*)(?::\+([^{}"'\\` + "`" + `]*))?\})`)
)

// grubWord is what the shell makes of the value of an assignment, with the variables of vars; others are empty. ok is false when text is more than one
// word, or has a command or one of the unknown variables.
func grubWord(text string, vars map[string]string, unknown map[string]bool) (value string, ok bool) {
	var b strings.Builder
	single, double := false, false
	for i := 0; i < len(text); i++ {
		c := text[i]
		switch {
		case single:
			if single = c != '\''; single {
				b.WriteByte(c)
			}
		case c == '\\':
			if i++; i == len(text) {
				return "", false
			}
			if text[i] == '\n' {
				continue
			}
			if double && !strings.ContainsRune("$`\"\\", rune(text[i])) {
				b.WriteByte('\\')
			}
			b.WriteByte(text[i])
		case c == '"':
			double = !double
		case c == '\'' && !double:
			single = true
		case c == '`':
			return "", false
		case c == '$':
			m := shellVariableRe.FindStringSubmatch(text[i:])
			if m == nil {
				return "", false
			}
			name := m[1] + m[2]
			v := vars[name]
			if strings.Contains(m[0], ":+") && v != "" {
				if v, ok = grubWord(`"`+m[3]+`"`, vars, unknown); !ok {
					return "", false
				}
			}
			if unknown[name] {
				return "", false
			}
			if b.Len()+len(v) > bootMaxVariable {
				return "", false
			}
			b.WriteString(v) // the value of an assignment is not split
			i += len(m[0]) - 1
		case !double && (c == ' ' || c == '\t'):
			rest := strings.TrimSpace(text[i:])
			return b.String(), rest == "" || rest[0] == '#' && !strings.Contains(rest, "\n")
		case !double && strings.ContainsRune(";&|<>()\n", rune(c)):
			return "", false
		default:
			b.WriteByte(c)
		}
	}
	return b.String(), !single && !double
}

// processorNX looks for the flag nx of every processor. Only x86 has flags; the kernels of the others need no such feature that a machine can lack.
func processorNX(fsys hostfs.FS) (facts.Setting, error) {
	const file = "/proc/cpuinfo"
	data, err := fsys.ReadFile(file)
	if err != nil {
		return facts.Setting{}, err
	}
	if len(bytes.TrimSpace(data)) == 0 {
		return facts.Setting{}, undecided(file + " is empty")
	}
	lacking, n := 0, 0
	for line := range bytes.Lines(data) {
		key, value, _ := strings.Cut(string(line), ":")
		if strings.TrimSpace(key) != "flags" {
			continue
		}
		if n++; !slices.Contains(strings.Fields(value), "nx") {
			lacking++
		}
	}
	switch {
	case n == 0:
		return facts.Setting{Value: "yes", Explicit: true, Source: file + " has no flags of x86 processors"}, nil
	case lacking > 0:
		return facts.Setting{Value: "no", Explicit: true, Source: fmt.Sprintf("%s: %d of %d processors have no flag nx", file, lacking, n)}, nil
	}
	return facts.Setting{Value: "yes", Explicit: true, Source: file}, nil
}
