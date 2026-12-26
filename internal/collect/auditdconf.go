package collect

import (
	"cmp"
	"context"
	"fmt"
	"path"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/with-developer/vmsctl/internal/engine"
	"github.com/with-developer/vmsctl/internal/facts"
	"github.com/with-developer/vmsctl/internal/hostfs"
)

// Auditd are the `auditd` facts: the lines of /etc/audit/auditd.conf, and who can read the log that it names. Nothing is read from the log
// itself. Whether auditd runs, and whether it starts with that file, is a matter of the services and audit facts.
type Auditd struct {
	// Settings are lines of auditd.conf, by their name in small letters; of two lines for one setting auditd uses the last. The words that
	// auditd knows are in small letters too. A setting that has no line is there with an empty value and explicit false: what auditd
	// does then is not said. They are local_events, write_logs, log_file, log_group, log_format, flush, freq,
	// max_log_file_action, name_format, space_left, space_left_action, admin_space_left, admin_space_left_action, action_mail_acct,
	// disk_full_action, disk_error_action and overflow_action. write_logs is "no" also after log_format = NOLOG, which turns it off.
	Settings map[string]facts.Setting `json:"settings"`
	// Log says about the log that log_file names whether ("yes" or "no") no file in its directory has more permissions than 0600 ("mode"),
	// its group is root or the one that log_group names ("group"), and root owns its directory ("directory_owner"). The source says
	// what was found.
	Log map[string]facts.Setting `json:"log"`
}

// auditdSettingNames are the settings that the facts have.
var auditdSettingNames = []string{
	"local_events", "write_logs", "log_file", "log_group", "log_format", "flush", "freq", "max_log_file_action", "name_format",
	"space_left", "space_left_action", "admin_space_left", "admin_space_left_action", "action_mail_acct", "disk_full_action", "disk_error_action", "overflow_action",
}

// auditdText are those of them whose value is not a word that auditd knows, but a name of the host.
var auditdText = []string{"log_file", "log_group", "action_mail_acct"}

const (
	auditdMaxValue = 128 // of what is shown
	// auditLogMaxFiles and auditLogMaxDepth bound what is looked at in the directory of the log, which has num_logs files (999 at most).
	auditLogMaxFiles = 10_000
	auditLogMaxDepth = 8
	auditLogMode     = 0o600
	auditLogNamed    = 3 // files that are named
)

type auditdCollector struct{}

func (auditdCollector) Name() string          { return "auditd" }
func (auditdCollector) Version() int          { return 1 }
func (auditdCollector) Access() engine.Access { return engine.AccessFilesystem }
func (auditdCollector) Type() reflect.Type    { return reflect.TypeFor[Auditd]() }

func (auditdCollector) Collect(ctx context.Context, h *hostfs.Host) (engine.Facts, error) {
	a := &Auditd{Settings: map[string]facts.Setting{}, Log: map[string]facts.Setting{}}
	f := engine.Facts{Value: a, Complete: true}
	if h.Image { // auditd is for a host with a kernel of its own
		return f, nil
	}
	data, err := readAuditdConf(h.FS, false)
	if err == nil {
		a.Settings, err = parseAuditdConf(h.FS, data)
	}
	if err != nil {
		return engine.Facts{Value: a, Complete: false, Skipped: []string{err.Error()}}, nil
	}
	if data == nil && !slices.ContainsFunc(auditdPrograms, func(p string) bool { _, err := h.FS.Lstat(p); return !hostfs.IsMissing(err) }) {
		none := facts.Setting{Value: "no", Explicit: true, Source: "auditd is not installed, so there is no audit log"}
		a.Log = map[string]facts.Setting{"mode": none, "group": none, "directory_owner": none}
		return f, nil
	}
	r := auditLogReader{fsys: h.FS, live: h.Live, file: cmp.Or(a.Settings["log_file"].Value, "/var/log/audit/audit.log"), group: a.Settings["log_group"].Value}
	for _, look := range []struct {
		name string
		at   func(context.Context) (bool, string, error)
	}{{"mode", r.mode}, {"group", r.ofGroup}, {"directory_owner", r.dirOwner}} {
		ok, source, err := look.at(ctx)
		if err != nil {
			f.Unknown = append(f.Unknown, "log."+look.name)
			if !slices.Contains(f.Skipped, err.Error()) {
				f.Skipped = append(f.Skipped, err.Error())
			}
			continue
		}
		value := "no"
		if ok {
			value = "yes"
		}
		a.Log[look.name] = facts.Setting{Value: value, Explicit: true, Source: source}
	}
	slices.Sort(f.Unknown)
	slices.Sort(f.Skipped)
	return f, nil
}

// parseAuditdConf returns the settings. auditd does not start with a name or a value that it does not know. Such a value of a setting that is
// told is no answer to any question, so it is told as one that is not shown: it may be anything, written there by mistake. For the others
// nothing would say that auditd does not start.
func parseAuditdConf(fsys hostfs.FS, data []byte) (map[string]facts.Setting, error) {
	settings := map[string]facts.Setting{}
	for _, name := range auditdSettingNames {
		settings[name] = facts.Setting{Source: "no line of " + auditdConf + " sets " + name}
	}
	lines, err := auditdLines(data)
	if err != nil {
		return nil, err
	}
	for _, l := range lines {
		// What log_file and log_group name is looked at with the log, and a program with the rules.
		takes := l.program != "" && slices.Contains(auditdExecActions, l.name) || l.program == "" && (l.name == "log_file" || l.name == "log_group" || auditdTakes(fsys, l.name, l.value))
		if !slices.Contains(auditdSettingNames, l.name) {
			if !takes {
				return nil, undecided(l.source + ": auditd may not start with this setting or value")
			}
			continue
		}
		if !takes || len(l.value) > auditdMaxValue || strings.ContainsFunc(l.value, func(c rune) bool {
			return c > unicode.MaxASCII || !unicode.IsLetter(c) && !unicode.IsDigit(c) && !strings.ContainsRune("/._-+@%", c)
		}) {
			l.value = facts.Invalid("a value that is not shown")
		}
		settings[l.name] = facts.Setting{Value: l.value, Explicit: true, Source: l.source}
	}
	if off := auditdWritesNothing(lines); off != "" {
		settings["write_logs"] = facts.Setting{Value: "no", Explicit: true, Source: off}
	}
	return settings, nil
}

// auditLogReader looks at who can read the audit log.
type auditLogReader struct {
	fsys        hostfs.FS
	live        bool
	file, group string // log_file and log_group
}

// dir is the directory of the log.
func (r *auditLogReader) dir() (string, hostfs.FileInfo, error) {
	dir := path.Dir(r.file)
	if !path.IsAbs(r.file) || path.Clean(r.file) != r.file || len(dir) < 4 || dir == "/var/log" {
		return "", hostfs.FileInfo{}, undecided("where the audit log is cannot be told: log_file of " + auditdConf + " is not one that auditd takes")
	}
	// A link that another user can change says nothing about what auditd will write to.
	if li, err := r.fsys.Lstat(dir); err == nil && li.IsSymlink() && li.UID != 0 {
		return "", hostfs.FileInfo{}, undecided(dir + " is a symbolic link of another user than root")
	}
	fi, err := r.fsys.Stat(dir)
	switch {
	case hostfs.IsMissing(err):
		return "", fi, undecided("there is no audit log: " + dir + " does not exist")
	case err != nil:
		return "", fi, err
	case !fi.IsDir():
		return "", fi, undecided(dir + ", where the audit log is, is not a directory")
	}
	return dir, fi, nil
}

// log is the file that auditd writes to.
func (r *auditLogReader) log() (hostfs.FileInfo, error) {
	if _, _, err := r.dir(); err != nil {
		return hostfs.FileInfo{}, err
	}
	fi, err := r.fsys.Lstat(r.file)
	switch {
	case err == nil && fi.IsSymlink():
		return fi, undecided(r.file + " is a symbolic link: what auditd writes to is not known")
	case hostfs.IsMissing(err) && !r.live:
		return fi, undecided("there is no audit log: " + r.file + " does not exist in this mounted root, where its file system may not be mounted")
	case hostfs.IsMissing(err):
		return fi, undecided("there is no audit log: " + r.file + " does not exist")
	case err == nil && !fi.IsRegular():
		return fi, undecided(r.file + " is not a regular file")
	}
	return fi, err
}

func (r *auditLogReader) dirOwner(context.Context) (bool, string, error) {
	dir, fi, err := r.dir()
	if err != nil {
		return false, "", err
	}
	if fi.UID != 0 {
		return false, fmt.Sprintf("%s is owned by the user with the ID %d", dir, fi.UID), nil
	}
	// The mount point of a file system that is not mounted says nothing about the directory.
	if _, err := r.log(); err != nil && !r.live {
		return false, "", err
	}
	return true, dir + " is owned by root", nil
}

func (r *auditLogReader) ofGroup(context.Context) (bool, string, error) {
	fi, err := r.log()
	if err != nil {
		return false, "", err
	}
	if fi.GID == 0 {
		return true, r.file + " has the group root", nil
	}
	gid := strconv.FormatInt(fi.GID, 10)
	if r.group != "" && r.group != "0" && r.group != "root" {
		id := r.group
		if _, err := strconv.ParseUint(id, 10, 32); err != nil {
			if id = accountIDs(r.fsys, "/etc/group")[r.group]; id == "" {
				return false, "", undecided("the ID of the group that log_group of " + auditdConf + " names is not known: it is not in /etc/group")
			}
		}
		if id == gid {
			return true, r.file + " has the group of log_group, with the ID " + gid, nil
		}
	}
	return false, r.file + " has the group with the ID " + gid + ", which is neither root nor that of log_group", nil
}

// mode looks at all files below the directory, as the STIG's find does.
func (r *auditLogReader) mode(ctx context.Context) (bool, string, error) {
	top, _, err := r.dir()
	if err != nil {
		return false, "", err
	}
	if _, err := r.log(); err != nil {
		return false, "", err
	}
	type level struct {
		dir   string
		depth int
	}
	var open []string
	files, more := 0, 0
	for todo := []level{{top, 0}}; len(todo) > 0; todo = todo[1:] {
		at := todo[0]
		entries, err := r.fsys.ReadDir(at.dir)
		if err != nil {
			if hostfs.IsMissing(err) && at.depth > 0 {
				continue
			}
			return false, "", err
		}
		for _, e := range entries {
			if files++; files > auditLogMaxFiles || ctx.Err() != nil {
				return false, "", undecided("there are too many files in " + top)
			}
			switch {
			case e.IsDir() && at.depth == auditLogMaxDepth:
				return false, "", undecided("there are too many directories in " + top)
			case e.IsDir():
				todo = append(todo, level{path.Join(at.dir, e.Name()), at.depth + 1})
			case !e.IsRegular() || e.Perm()&^auditLogMode == 0:
			case len(open) == auditLogNamed:
				more++
			default:
				open = append(open, fmt.Sprintf("%s has mode %04o", path.Join(at.dir, e.Name()), e.Perm()))
			}
		}
	}
	if len(open) == 0 {
		return true, "no file in " + top + " has more permissions than 0600", nil
	}
	if more > 0 {
		open = append(open, fmt.Sprintf("and %d more", more))
	}
	return false, strings.Join(open, ", "), nil
}
