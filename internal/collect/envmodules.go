package collect

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/with-developer/vmsctl/internal/hostfs"
)

// The package environment-modules of Enterprise Linux 9 has a file for each shell that evaluates what `modulecmd.tcl SHELL autoinit` prints. vmsctl never runs
// it. What it prints has no umask in it when nothing but the program itself decides that: nobody changed the program, and there is no Tcl of the site or of a
// user that it runs. That is known for version 5.3.0, whose reads of files and of the environment were listed (#803), and for no other.

const (
	modulesCommand = "/usr/share/Modules/libexec/modulecmd.tcl"
	modulesInitDir = "/usr/share/Modules/init"
	modulesConfig  = "/etc/environment-modules"
	modulesRC      = ".modulerc" // in a home
)

// modulesAutoinit are the files that evaluate it, with the line that runs the program.
var modulesAutoinit = map[string]string{
	modulesInitDir + "/bash": `eval "$(${_mlre:-}/usr/bin/tclsh '` + modulesCommand + `' bash autoinit)"`,
	modulesInitDir + "/sh":   `_mlcode=$(${_mlre:-}/usr/bin/tclsh '` + modulesCommand + `' sh autoinit)`,
	modulesInitDir + "/csh":  "eval \"`/usr/bin/tclsh '" + modulesCommand + "' csh autoinit`\"",
	modulesInitDir + "/tcsh": "eval \"`/usr/bin/tclsh '" + modulesCommand + "' tcsh autoinit`\"",
}

// modulesEvals are the words after eval in the files for bash and sh.
var modulesEvals = []string{`"$(${_mlre:-}/usr/bin/tclsh '` + modulesCommand + `' bash autoinit)"`, `"$_mlcode"`}

// modulesFacts are parts of modulecmd.tcl 5.3.0 as Enterprise Linux 9 builds it: its version, and each place that names Tcl for it to run.
var modulesFacts = []string{
	"report {Modules Release 5.3.0",
	"siteconfig {{} {" + modulesConfig + "/siteconfig.tcl} 0 s}",
	"extra_siteconfig {MODULES_SITECONFIG <undef> 1 s {}}",
	"rcfile {MODULERCFILE <undef> 0 s}",
	"if {[file isfile {" + modulesConfig + "/rc}]} {",
	"cmdModuleSource load {" + modulesConfig + "/initrc}",
	"if {[get-env MODULEPATH] eq {} && [get-env LOADEDMODULES] eq {}} {",
}

// tclInterpreter is what modulesTcl calls by its other name.
const tclInterpreter = "/usr/bin/tclsh8.6"

// modulesTcl is everything that runs, by the name that the packages environment-modules and tcl have for it: the program and the files that evaluate its
// output, the completions that it has an interactive shell read, and the interpreter with its library.
var modulesTcl = []string{
	modulesCommand, modulesInitDir + "/bash", modulesInitDir + "/sh", modulesInitDir + "/csh", modulesInitDir + "/tcsh",
	modulesInitDir + "/bash_completion", modulesInitDir + "/tcsh_completion", "/usr/lib64/libtclenvmodules.so",
	tclInterpreter, "/usr/lib64/libtcl8.6.so", "/usr/share/tcl8.6/init.tcl", "/usr/share/tcl8.6/auto.tcl", "/usr/share/tcl8.6/package.tcl",
	"/usr/share/tcl8.6/tm.tcl", "/usr/share/tcl8.6/clock.tcl", "/usr/share/tcl8.6/tclIndex",
}

var (
	// modulesEnvRe is a line that may give the program another environment than a session starts with, or that loads a module, whose file can print anything: a
	// variable of environment-modules, of Tcl or of the dynamic loader, HOME, a variable whose name is not written there, or the commands module and ml.
	modulesEnvRe = regexp.MustCompile(`(?i:modulerc)|(?:^|[^A-Za-z0-9])(?:_*MODULE|LOADEDMODULES|LMFILES|TCL|LD_)|` +
		`(?:^|[^\w/.$-])(?:module|ml|_module_raw)(?:$|[^\w/.-])|modulecmd|` +
		`(?:^|[\s;&|("'])HOME["']?(?:\s|\+?=|$)|\{HOME:?=|\b(?:set|foreach)\s(?:[^;&|]*\s)?home(?:\s|=|$)|\bset\s+(?:-\w+\s+)*\$\w+\s*=|` +
		"\\bsetenv\\s+[\"']?[$`]|" + `\b(?:export|(?:declare|typeset)\s+-\w*x\w*)\s+(?:-\w+\s+)*["']?[$` + "`]")
	// A variable whose name is not written there, but which the shell exports only after a set -a. bash-completion has many.
	namelessRe  = regexp.MustCompile(`\b(?:declare|typeset|readonly|local|read|printf\s+-v)\s+(?:-\w+\s+)*["']?[$` + "`]")
	exportAllRe = regexp.MustCompile(`\bset\s+(?:-\w+\s+)*-\w*a|\ballexport\b`)
	// The variables of modulesEnvRe, by how their names start.
	modulesVariables = []string{"MODULE", "_MODULE", "__MODULE", "LOADEDMODULES", "_LMFILES_", "TCL", "LD_", "HOME"}
	// What pam_env reads besides its own files, which may be a file of the user.
	pamEnvOtherRe = regexp.MustCompile(`\b(?:conffile|envfile|user_readenv)\b`)
	sshdLineRe    = regexp.MustCompile(`(?i)^"?(include|acceptenv|permituserenvironment)"?[\s=]+(.*)$`)
	// What sshd_config of Enterprise Linux 9 includes, and what that does.
	sshdStockIncludes = []string{"/etc/ssh/sshd_config.d/*.conf", "/etc/crypto-policies/back-ends/opensshserver.config"}
)

// stockWhich is a line of which2.sh, of the package which: the variable is "-f" or empty there, and the function which is exported.
const stockWhich = "export ${which_opt} which"

func changesModules(line string) bool { return line != stockWhich && modulesEnvRe.MatchString(line) }

// sshdChangesModules is the same for a line of the SSH server, which may also take variables from the user, or read another file.
func sshdChangesModules(line string) bool {
	m := sshdLineRe.FindStringSubmatch(line)
	if m == nil {
		return modulesEnvRe.MatchString(line)
	}
	value := strings.Trim(m[2], ` "`)
	switch strings.ToLower(m[1]) {
	case "include":
		return !slices.Contains(sshdStockIncludes, value)
	case "permituserenvironment":
		return value != "no"
	}
	return modulesEnvRe.MatchString(line) || slices.ContainsFunc(strings.Fields(strings.ReplaceAll(m[2], `"`, " ")), func(pattern string) bool {
		k := strings.IndexAny(pattern, "*?")
		return k >= 0 && slices.ContainsFunc(modulesVariables, func(name string) bool {
			return strings.HasPrefix(name, pattern[:k]) || strings.HasPrefix(pattern[:k], name)
		})
	})
}

// modulesPrintUmask says why what environment-modules prints may have a umask in it, "" when it has none. startup are the files that the shells read, with what
// facts call them.
func modulesPrintUmask(ctx context.Context, h *hostfs.Host, startup map[string]string) string {
	for _, check := range []func() error{
		func() error { return modulesUnchanged(ctx, h.FS) },
		func() error { return modulesWithoutCode(h.FS) },
		func() error { return modulesEnvironment(ctx, h.FS, startup) },
		func() error { return modulesOfUsers(ctx, h) },
	} {
		if err := check(); err != nil {
			return "what environment-modules prints may set the umask: " + err.Error()
		}
	}
	return ""
}

// modulesUnchanged is an error unless the program is the one that is known, as its package brought it.
func modulesUnchanged(ctx context.Context, fsys hostfs.FS) error {
	digests, err := rpmDigests(ctx, fsys, "environment-modules", "tcl")
	if err != nil {
		return err
	}
	for _, name := range modulesTcl {
		if err := ctx.Err(); err != nil {
			return err
		}
		at := name
		if name == tclInterpreter {
			at = "/usr/bin/tclsh" // a link to it, which may lead elsewhere
		}
		data, err := fsys.ReadFile(at)
		if err != nil {
			return err
		}
		if sum := sha256.Sum256(data); !slices.Contains(digests[name], hex.EncodeToString(sum[:])) {
			return errors.New(at + " is not the one that its package brought, by the rpm database")
		}
		want := modulesFacts
		if name != modulesCommand {
			want = []string{modulesAutoinit[name]}
		}
		if slices.ContainsFunc(want, func(part string) bool { return !bytes.Contains(data, []byte(part)) }) {
			return errors.New(at + " is not of a version that vmsctl knows")
		}
	}
	return nil
}

// modulesWithoutCode is an error unless the Tcl files of the site have nothing but comments.
func modulesWithoutCode(fsys hostfs.FS) error {
	for _, name := range []string{"siteconfig.tcl", "rc", "initrc"} {
		name = modulesConfig + "/" + name
		data, err := fsys.ReadFile(name)
		switch {
		case hostfs.IsMissing(err):
		case err != nil:
			return err
		case !onlyTclComments(string(data)):
			return errors.New(name + " has more than comments")
		}
	}
	return nil
}

// onlyTclComments reports whether a Tcl script has no command. A comment starts with a # where a command would, and a backslash at the end of its line takes the
// next one into it. The program reads one file with a carriage return as the end of a line and another without, so both have to be so.
func onlyTclComments(script string) bool {
	return tclHasNoCommand(script) && (!strings.Contains(script, "\r") ||
		tclHasNoCommand(strings.ReplaceAll(strings.ReplaceAll(script, "\r\n", "\n"), "\r", "\n")))
}

func tclHasNoCommand(script string) bool {
	for k := 0; k < len(script); k++ {
		switch c := script[k]; {
		case strings.IndexByte(" \t\n\v\f\r;", c) >= 0:
			continue
		case c != '#':
			return false
		}
		for ; k < len(script) && script[k] != '\n'; k++ {
			if script[k] != '\\' {
				continue
			}
			if script[k-1] >= 0x80 { // it may be a part of a character, in the encoding of the session
				return false
			}
			k++
		}
	}
	return true
}

// modulesEnvironment is an error when a session may start the program with a variable that changes what it runs, or loads a module.
func modulesEnvironment(ctx context.Context, fsys hostfs.FS, startup map[string]string) error {
	files, err := environmentFiles(fsys)
	if err != nil {
		return err
	}
	// /etc/locale.conf is what the stock lang.sh and lang.csh export from.
	files = append(files, "/etc/profile.d/sh.local", "/etc/profile.d/csh.local", "/etc/locale.conf")
	files = slices.AppendSeq(files, maps.Keys(startup))
	server, err := globAll(fsys, "/etc/ssh/sshd_config.d/*.conf")
	if err != nil {
		return err
	}
	var pam []string
	for _, dir := range pamDirs {
		services, err := globAll(fsys, dir+"/*")
		if err != nil {
			return err
		}
		pam = append(pam, services...)
	}
	changes := changesModules
	for _, name := range files {
		if line, err := lineWith(fsys, name, exportAllRe.MatchString); err == nil && line > 0 { // the loop below has the errors
			changes = func(line string) bool { return changesModules(line) || namelessRe.MatchString(line) }
			break
		}
	}
	for _, set := range []struct {
		files   []string
		changes func(line string) bool
	}{
		{files, changes},
		{append(server, "/etc/ssh/sshd_config", "/etc/sysconfig/sshd"), sshdChangesModules},
		{pam, pamEnvOtherRe.MatchString},
	} {
		slices.Sort(set.files)
		for _, name := range slices.Compact(set.files) {
			if err := ctx.Err(); err != nil {
				return err
			}
			if slices.Contains(modulesTcl, name) { // the files of the package itself
				continue
			}
			label := cmp.Or(startup[name], name)
			line, err := lineWith(fsys, name, set.changes)
			if err != nil {
				if fi, err := fsys.Stat(name); err == nil && fi.IsDir() {
					continue // nothing reads it
				}
				return errors.New(label + ": vmsctl cannot read it")
			}
			if line > 0 {
				return fmt.Errorf("%s:%d may load a module, or set a variable that changes what the program runs", label, line)
			}
		}
	}
	return nil
}

// modulesOfUsers is an error when a user has a file that the program runs, or may have one.
func modulesOfUsers(ctx context.Context, h *hostfs.Host) error {
	homes := map[string]bool{}
	var unseen error
	var skipped []string
	nis, err := eachEntry(h.FS, "/etc/passwd", 7, func(f []string, _ string) error {
		uid, err := strconv.ParseInt(f[2], 10, 64)
		switch home := path.Clean(f[5]); {
		case err != nil:
			return errMalformed
		case !interactive(uid, f[6]):
		case goesUp(f[5]):
			unseen = errors.New(f[5] + ": a home directory with .. in its path is not looked at")
		case path.IsAbs(home):
			homes[home] = true
		}
		return nil
	}, &skipped)
	switch {
	case err != nil:
		return err
	case unseen != nil:
		return unseen
	case nis.unseen != "":
		return errors.New(nis.unseen)
	case len(skipped) > 0:
		return errors.New(skipped[0])
	}
	files, err := globAll(h.FS, "/home/*/"+modulesRC) // also of accounts that a directory has
	if err != nil {
		return err
	}
	files = append(files, "/"+modulesRC) // of a user whose home is not there
	for home := range homes {
		if why := maybeUnmounted(h, home); why != "" {
			return errors.New(why)
		}
		files = append(files, path.Join(home, modulesRC))
	}
	slices.Sort(files) // the same one is named in each scan
	for _, name := range slices.Compact(files) {
		if err := ctx.Err(); err != nil {
			return err
		}
		if _, err := h.FS.Stat(name); err == nil {
			return errors.New(name + " runs in the sessions of its user")
		} else if !hostfs.IsMissing(err) {
			return err
		}
	}
	return nil
}
