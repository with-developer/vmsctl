package collect

import (
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/with-developer/vmsctl/internal/facts"
	"github.com/with-developer/vmsctl/internal/hostfs"
)

// macAtBoot is what the boot menu makes of SELinux or AppArmor, whatever their own files say.
type macAtBoot struct {
	// mode is the weakest one that an entry starts: enforcing, the one for only logging, or "disabled".
	mode facts.Setting
	err  error // why mode is not known
	// off is "yes" when an entry starts the kernel without it.
	off    facts.Setting
	offErr error // why off is not known
	// enforced is "yes" when an entry starts it enforcing, whatever the others do.
	enforced    facts.Setting
	enforcedErr error // why enforced is not known
}

// bootMode returns the mode that a module starts in with these arguments, and the argument that decides it, "" when none does.
type bootMode func(said map[string]string) (mode, by string)

var (
	// atoiPositiveRe and atoiNegativeRe are numbers to atoi of C, which takes what is no number for 0.
	atoiPositiveRe = regexp.MustCompile(`^\+?0*[1-9]`)
	atoiNegativeRe = regexp.MustCompile(`^-0*[1-9]`)
)

// selinuxAtBoot takes the mode of the file, which counts where an entry has no enforcing=. libselinux passes over a negative one.
func selinuxAtBoot(fsys hostfs.FS, file facts.Setting) macAtBoot {
	return moduleAtBoot(fsys, selinuxOn, "enforcing", file.Value, func(said map[string]string) (mode, by string) {
		switch value, ok := said[selinuxEnforcing]; {
		case !ok || atoiNegativeRe.MatchString(value):
			return file.Value, ""
		case atoiPositiveRe.MatchString(value):
			return "enforcing", selinuxEnforcing + "=1"
		}
		return "permissive", selinuxEnforcing + "=0"
	})
}

func apparmorAtBoot(fsys hostfs.FS) macAtBoot {
	return moduleAtBoot(fsys, apparmorOn, "enforce", "enforce", func(said map[string]string) (mode, by string) {
		if _, ok := said[apparmorMasked]; ok { // the unit loads the profiles
			return "disabled", apparmorMasked + "=apparmor.service"
		}
		if said[apparmorMode] == "complain" {
			return "complain", apparmorMode + "=complain"
		}
		return "enforce", ""
	})
}

// moduleAtBoot looks at what each entry of the boot menu makes of a security module, and without a menu at the kernels in /boot. file is the mode that the module has
// without an argument.
func moduleAtBoot(fsys hostfs.FS, module, enforcing, file string, modeOf bootMode) macAtBoot {
	r := &bootReader{fsys: fsys}
	r.read()
	r.readOthers()
	kernels := kernelBuilds{fsys: fsys, read: map[string]*kernelBuild{}}
	if r.none {
		return withoutMenu(kernels.of(""), module, enforcing, file)
	}
	const menu = "the boot menu"
	b := macAtBoot{mode: facts.Setting{Value: enforcing, Source: menu}, off: facts.Setting{Value: "no", Source: menu}, enforced: facts.Setting{Value: "no", Source: menu}}
	if len(r.problems) > 0 {
		b.err = undecided(r.problems[0])
		b.offErr, b.enforcedErr = b.err, b.err
	}
	for _, e := range r.entries {
		said, builds := r.arguments(e), kernels.of(e.kernel)
		// Of all ways to read the entry: those without the module, those that surely are not enforcing, those that surely are, and those that are not known. One can be in
		// two of them, when the module may not start, and would not enforce.
		ways, without, weak, enforced, open := len(said)*len(builds), 0, 0, 0, 0
		canEnforce := false
		whyOff, whyWeak, whyEnforced, whyOpen, weakMode := "", "", "", "", ""
		for _, arguments := range said {
			if _, ok := said[0][notKnownWhich]; ok {
				open += len(builds)
				canEnforce = true
				continue
			}
			before := without
			for _, build := range builds {
				by, unsure := build.withoutModule(module, arguments)
				_, more := arguments[bootConfig]
				if more && by != "" && build != nil && by == build.startsWithout(module) { // an argument can ask for it
					by = ""
				}
				if more && by == "" && unsure == "" {
					unsure = "with bootconfig there can be arguments in the initramfs, which vmsctl does not read"
				}
				if by != "" {
					without, whyOff = without+1, by
					continue
				}
				mode, by := modeOf(arguments)
				if unsure != "" {
					open, whyOpen = open+1, unsure
				}
				switch {
				case mode != enforcing:
					weak, whyWeak, weakMode = weak+1, by, mode
					canEnforce = canEnforce || more
				case unsure == "":
					enforced, whyEnforced = enforced+1, by
				default:
					canEnforce = true
				}
			}
			if n := without - before; n > 0 && n < len(builds) {
				whyOpen = "the kernels in /boot were not built to start the same security modules, and which one this is is not known"
			}
		}
		in := func(by string) string {
			if by == "" {
				return e.source
			}
			return by + " in " + e.source
		}
		unsure := undecided(e.source + ": what a variable of GRUB in the arguments stands for is not known")
		if whyOpen != "" {
			unsure = undecided(e.source + ": " + whyOpen)
		}
		switch {
		case b.off.Value == "yes": // of an entry before it
		case without == ways:
			b.off, b.offErr = facts.Setting{Value: "yes", Explicit: true, Source: in(whyOff)}, nil
		case without+open > 0 && b.offErr == nil:
			b.offErr = unsure
		}
		switch {
		case b.mode.Value != enforcing:
		case without == ways:
			b.mode, b.err = facts.Setting{Value: "disabled", Explicit: true, Source: in(whyOff)}, nil
		case without+weak == ways:
			b.mode, b.err = facts.Setting{Value: weakMode, Explicit: true, Source: in(whyWeak)}, nil
		case without+weak+open > 0 && b.err == nil:
			b.err = unsure
		case whyEnforced != "" && !b.mode.Explicit:
			b.mode.Explicit, b.mode.Source = true, in(whyEnforced)
		}
		switch {
		case b.enforced.Value == "yes":
		case enforced == ways:
			b.enforced, b.enforcedErr = facts.Setting{Value: "yes", Explicit: true, Source: in(whyEnforced)}, nil
		case (enforced > 0 || canEnforce) && b.enforcedErr == nil:
			b.enforcedErr = unsure
		}
	}
	return b
}

// withoutMenu is for a root in which no boot menu was found, as where /boot is a file system that is not mounted: the files decide. But when there are configurations of
// kernels, and one of them does not start the module by itself, an argument would have to ask for it, and nobody knows whether one does.
func withoutMenu(builds []*kernelBuild, module, enforcing, file string) macAtBoot {
	const none = "no boot menu was found"
	b := macAtBoot{mode: facts.Setting{Value: file, Source: none}, off: facts.Setting{Value: "no", Source: none}, enforced: facts.Setting{Value: "no", Source: none}}
	for _, build := range builds {
		by, unsure := build.withoutModule(module, nil)
		if why := by + unsure; why != "" {
			b.offErr = undecided(none + " that has the arguments of the kernel, and without one: " + why)
			break
		}
	}
	b.err = b.offErr
	if file == enforcing {
		b.enforced.Value, b.enforcedErr = "yes", b.offErr
	}
	return b
}

// readOthers adds the boot menus that no RHEL has: that of Debian and Ubuntu, which has its entries written out, and those of small computers.
func (r *bootReader) readOthers() {
	const dir = "/boot/grub/"
	if r.none { // so far
		r.problems = nil
	}
	r.grubConfigs([]string{dir + "grub.cfg", dir + "custom.cfg"})
	r.grubEnvironment(dir + "grubenv")
	r.raspberryPi()
	r.extlinux()
	r.none = len(r.entries) == 0 && len(r.problems) == 0
}

// raspberryPi reads the arguments that the firmware of a Raspberry Pi gives every kernel. The firmware has them in its own partition, at /boot/firmware, or at /boot in
// older systems. In newer ones the file in /boot only says that it has moved.
func (r *bootReader) raspberryPi() {
	for _, dir := range []string{"/boot/firmware/", "/boot/"} {
		if config, err := r.fsys.ReadFile(dir + "config.txt"); err != nil && !hostfs.IsMissing(err) {
			r.problem(err)
		} else {
			for line := range strings.Lines(string(config)) {
				line = strings.TrimSpace(line)
				key, value, _ := strings.Cut(line, "=")
				word, _ := cutBlank(line)
				if key = strings.TrimSpace(key); key == "os_prefix" || word == "include" || key == "cmdline" && strings.TrimSpace(value) != "cmdline.txt" {
					r.problems = append(r.problems, dir+"config.txt can name another file for the arguments of the kernel, which vmsctl does not read")
					break
				}
			}
		}
		file := dir + "cmdline.txt"
		data, err := r.fsys.ReadFile(file)
		if hostfs.IsMissing(err) || err == nil && strings.HasPrefix(string(data), "DO NOT EDIT THIS FILE") {
			continue
		}
		if err != nil {
			r.problem(err)
			return
		}
		arguments, more, _ := strings.Cut(strings.TrimSpace(string(data)), "\n")
		if more != "" {
			r.problems = append(r.problems, file+": the arguments of the kernel have to be on one line")
		}
		r.entries = append(r.entries, bootEntry{source: file, options: []string{arguments}, plain: true})
		return
	}
}

// extlinux reads the menu of U-Boot, which has the format of SYSLINUX.
func (r *bootReader) extlinux() {
	const file = "/boot/extlinux/extlinux.conf"
	data, err := r.fsys.ReadFile(file)
	if err != nil {
		if !hostfs.IsMissing(err) {
			r.problem(err)
		}
		return
	}
	var e bootEntry
	labels, more := 0, ""
	end := func() {
		if e.kernel != "" {
			e.options = []string{strings.TrimSpace(more + " " + strings.Join(e.options, ""))}
			r.entries = append(r.entries, e)
		}
		e, more = bootEntry{source: file, plain: true}, ""
	}
	end()
	odd := func(n int) {
		r.problems = append(r.problems, file+":"+strconv.Itoa(n)+": vmsctl does not follow what this line does to the arguments of the kernel")
	}
	n := 0
	for line := range strings.Lines(string(data)) {
		n++
		key, value := cutBlank(strings.TrimSpace(line))
		switch key = strings.ToLower(key); key {
		case "label":
			end()
			labels++
		case "linux", "kernel", "fit":
			e.kernel, more = cutBlank(value)
		case "append":
			if labels == 0 || strings.Contains(value, "$") { // for all entries, or with variables of U-Boot
				odd(n)
			}
			e.options, e.source = []string{value}, file+":"+strconv.Itoa(n)
		case "include":
			odd(n)
		case "menu":
			if what, _ := cutBlank(value); strings.EqualFold(what, "include") {
				odd(n)
			}
		}
	}
	end()
}

// kernelBuild is what the configuration that a kernel was built with says of the large security modules, of which the kernel starts one. A nil one is a kernel
// whose configuration is not there: distributions build theirs so that the module that they configure starts.
type kernelBuild struct {
	file string
	err  error           // why the file cannot be read
	has  map[string]bool // the modules that are in the kernel
	// list is CONFIG_LSM, the modules that it starts without an argument. Before Linux 5.1 there is one instead, single, and no lsm=.
	list, single       string
	hasList, hasSingle bool
	// off are the modules that are off until an argument turns them on, which kernels before 5.1 can have.
	off map[string]bool
	// selinuxArgument is true when the kernel knows selinux=. That of Debian does not.
	selinuxArgument bool
	// arguments is true when there are some about the modules in the kernel itself.
	arguments bool
}

// largeModules are the modules of which a kernel starts the first in its list that it has.
var largeModules = []string{selinuxOn, apparmorOn, "smack"}

// withoutModule returns what keeps the kernel from starting a module with these arguments, "" when nothing does. unsure is not empty when that is not certain. Linux
// starts one of the large modules, the first in the list that is not turned off, but one with patches for more than one may start both: what follows another one is not judged.
func (k *kernelBuild) withoutModule(module string, said map[string]string) (by, unsure string) {
	known := k != nil && k.err == nil
	if known && !k.has[module] {
		return k.file + " (a kernel that was built without " + module + ")", ""
	}
	if known && k.arguments {
		return "", k.file + " has arguments in CONFIG_CMDLINE, which vmsctl does not put together with those of the entry"
	}
	value, set := said[module]
	switch {
	case value == "0" && (module != selinuxOn || !known || k.selinuxArgument):
		return module + "=0", ""
	case known && k.off[module] && !set:
		return k.startsWithout(module), ""
	}
	first := func(list string, modules []string) string {
		for _, name := range modules {
			switch {
			case !slices.Contains(largeModules, name), known && !k.has[name], name == apparmorOn && said[name] == "0", name == selinuxOn && said[name] == "0" && known && k.selinuxArgument:
			default:
				return list + " names " + name + " before " + module + ", and Linux starts only the first of these"
			}
		}
		return ""
	}
	if list, ok := said[securityModules]; ok && (!known || k.hasList || !k.hasSingle) {
		modules := strings.Split(list, ",") // each as it is, blanks and capitals too
		at := slices.Index(modules, module)
		if at < 0 {
			return securityModules + "= without " + module, ""
		}
		return "", first(securityModules+"=", modules[:at])
	}
	if name, ok := said[securityModule]; ok {
		if name != module {
			return securityModule + "= with another module", ""
		}
		return "", "" // the kernel turns the other large ones off
	}
	switch {
	case k == nil:
		return "", ""
	case k.err != nil:
		return "", withoutAnyMachineID(k.err.Error())
	case k.hasList:
		modules := strings.Split(k.list, ",")
		at := slices.Index(modules, module)
		if at < 0 {
			return k.startsWithout(module), ""
		}
		return "", first(k.file, modules[:at])
	case !k.hasSingle:
		return "", k.file + " does not say which security modules the kernel starts"
	case k.single != module:
		return k.startsWithout(module), ""
	}
	return "", ""
}

func (k *kernelBuild) startsWithout(module string) string {
	return k.file + " (a kernel that was built to start without " + module + ")"
}

// kernelBuilds reads the configurations of the kernels.
type kernelBuilds struct {
	fsys hostfs.FS
	read map[string]*kernelBuild
	all  []*kernelBuild
}

const (
	kernelConfigs    = "/boot/config-"
	maxKernelConfigs = 50
)

var (
	kernelVersionRe = regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z._+~-]*$`)
	anyMachineIDRe  = regexp.MustCompile(`[0-9a-f]{32}`)
	kernelOptionRe  = regexp.MustCompile(`(?m)^(?:# )?CONFIG_([A-Z0-9_]+)(?:=(?:"([^\n]*)"|([^"\n]*?))| is not set)\r?$`)
)

// withoutAnyMachineID takes the ID of the machine out of the name of a file of a kernel, as in config-0-rescue-ID.
func withoutAnyMachineID(s string) string { return anyMachineIDRe.ReplaceAllString(s, "*") }

// of returns the configuration of the kernel that an entry starts. For one that has none, as a rescue kernel, which is a copy of another, or a link to a
// kernel, it returns those of all kernels in /boot.
func (b *kernelBuilds) of(kernel string) []*kernelBuild {
	version, ok := strings.CutPrefix(path.Base(kernel), "vmlinuz-")
	if !ok && path.Base(kernel) == "linux" { // the layout of the Boot Loader Specification: ID/VERSION/linux
		version, ok = path.Base(path.Dir(kernel)), true
	}
	if ok && kernelVersionRe.MatchString(version) {
		for _, file := range []string{kernelConfigs + version, "/lib/modules/" + version + "/config"} {
			if k := b.config(file); k != nil {
				return []*kernelBuild{k}
			}
		}
	}
	if b.all == nil {
		entries, err := b.fsys.ReadDir(path.Dir(kernelConfigs))
		if err != nil && !hostfs.IsMissing(err) {
			b.all = append(b.all, &kernelBuild{err: err})
		}
		for _, e := range entries {
			if !strings.HasPrefix(e.Name(), path.Base(kernelConfigs)) {
				continue
			}
			if len(b.all) >= maxKernelConfigs {
				b.all = append(b.all, &kernelBuild{err: undecided("/boot has too many configurations of kernels")})
				break
			}
			if k := b.config(path.Join(path.Dir(kernelConfigs), e.Name())); k != nil {
				b.all = append(b.all, k)
			}
		}
		if len(b.all) == 0 {
			b.all = []*kernelBuild{nil}
		}
	}
	return b.all
}

// config reads the configuration of a kernel, nil when there is none.
func (b *kernelBuilds) config(file string) *kernelBuild {
	if k, ok := b.read[file]; ok {
		return k
	}
	data, err := b.fsys.ReadFile(file)
	var k *kernelBuild
	if err == nil {
		k = parseKernelBuild(withoutAnyMachineID(file), data)
	} else if !hostfs.IsMissing(err) {
		k = &kernelBuild{err: err}
	}
	b.read[file] = k
	return k
}

func parseKernelBuild(file string, data []byte) *kernelBuild {
	k := &kernelBuild{file: file, has: map[string]bool{}, off: map[string]bool{}}
	found := false
	for _, m := range kernelOptionRe.FindAllSubmatch(data, -1) {
		found = true
		name, value := string(m[1]), string(m[2])+string(m[3])
		module, option, _ := strings.Cut(strings.ToLower(strings.TrimPrefix(name, "SECURITY_")), "_")
		switch {
		case name == "LSM":
			k.list, k.hasList = value, m[2] != nil
		case name == "DEFAULT_SECURITY":
			k.single, k.hasSingle = value, m[2] != nil
		case name == "CMDLINE":
			said := kernelArguments(strings.ReplaceAll(value, `\"`, `"`), false)
			k.arguments = slices.ContainsFunc([]string{selinuxOn, selinuxEnforcing, apparmorOn, apparmorMode, apparmorMasked, securityModules, securityModule, bootConfig}, func(name string) bool {
				_, ok := said[name]
				return ok
			})
		case !strings.HasPrefix(name, "SECURITY_") || !slices.Contains(largeModules, module):
		case option == "":
			k.has[module] = value == "y"
		case option == "bootparam" && module == selinuxOn:
			k.selinuxArgument = value == "y"
		case option == "bootparam_value":
			k.off[module] = value == "0"
		}
	}
	if !found {
		return nil // it is no configuration
	}
	return k
}
