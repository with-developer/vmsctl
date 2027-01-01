package collect

import (
	"context"
	"fmt"
	"path"
	"reflect"
	"slices"
	"time"

	"github.com/with-developer/vmsctl/internal/engine"
	"github.com/with-developer/vmsctl/internal/facts"
	"github.com/with-developer/vmsctl/internal/hostfs"
)

// AIDE is the `aide` facts: what the file integrity checker AIDE (the package of Enterprise Linux) looks at, as it reads its configuration itself, and what runs it. They have the places of lines and the names of
// attributes, never the text of a line: the address of a database or a command of cron can hold a password.
type AIDE struct {
	// Present is true when the package aide is installed.
	Present bool `json:"present"`
	// Selections are the lines of /etc/aide.conf, and of the files that it includes, that select files to check.
	Selections []AIDESelection `json:"selections"`
	// AuditTools are the programs of the audit system in /usr/sbin that the STIG names, whether they are installed or not.
	AuditTools []AIDEAuditTool `json:"audit_tools"`
	// Check says in "scheduled" whether cron runs AIDE once a week or more often and mails the result: "yes", "no", or "review" when it runs in a way that a person has to judge, with the reason in the source. It is empty for a container image.
	Check map[string]facts.Setting `json:"check"`
}

// AIDESelection is a line that selects files.
type AIDESelection struct {
	// Source is the file and the number of the line.
	Source string `json:"source"`
	// Attributes are what AIDE checks of these files and reports when it changes, by their own names (sha512, acl, xattrs): groups are resolved.
	Attributes []string `json:"attributes"`
	// Unreported are those that AIDE checks but leaves out of every report (report_ignore_changed_attrs).
	Unreported []string `json:"unreported"`
}

// AIDEAuditTool is a program that AIDE has to watch, as what the audit log shows comes from it.
type AIDEAuditTool struct {
	Path string `json:"path"`
	// Compared is true when AIDE compares its contents by a SHA-512 checksum and reports a change. The line that selects it may be for a directory above it.
	Compared bool `json:"compared"`
	// Source is the line that decides, and why the file is not compared.
	Source string `json:"source"`
}

// aideAuditTools are the programs that the STIG of Enterprise Linux 9 names.
var aideAuditTools = []string{"auditctl", "auditd", "augenrules", "aureport", "ausearch", "autrace"}

// aideCollector reads what AIDE checks and what runs it; now is the clock, time.Now when nil.
type aideCollector struct{ now func() time.Time }

func (aideCollector) Name() string          { return "aide" }
func (aideCollector) Version() int          { return 1 }
func (aideCollector) Access() engine.Access { return engine.AccessFilesystem }
func (aideCollector) Type() reflect.Type    { return reflect.TypeFor[AIDE]() }

func (a aideCollector) Collect(ctx context.Context, h *hostfs.Host) (engine.Facts, error) {
	out := &AIDE{Selections: []AIDESelection{}, AuditTools: []AIDEAuditTool{}, Check: map[string]facts.Setting{}}
	f := engine.Facts{Value: out, Complete: true}
	version, err := installedRPM(ctx, h.FS, "aide")
	if err != nil {
		return f, err
	}
	if pending := rpmPending(h.FS); pending != "" {
		f.Complete, f.Skipped = false, []string{pending + ": changes that are not in the rpm database yet can be for the package aide"}
		return f, nil
	}
	if out.Present = version != ""; !out.Present {
		return f, nil
	}
	c := readAIDEConfig(h.FS, version)
	if c.problem != "" {
		f.Unknown, f.Skipped = []string{"selections", "audit_tools", "check"}, []string{c.problem}
		return f, nil
	}
	out.Selections = c.selections()
	for _, name := range aideAuditTools {
		tool, problem := c.auditTool("/usr/sbin/" + name)
		if problem != "" {
			f.Partial, f.Skipped = []string{"audit_tools"}, append(f.Skipped, problem)
			continue
		}
		out.AuditTools = append(out.AuditTools, tool)
	}
	if h.Image {
		return f, nil
	}
	if a.now == nil {
		a.now = time.Now
	}
	jobs := findAIDEJobs(ctx, h, c, a.now())
	run, known := jobs.result()
	if !known {
		f.Unknown, f.Skipped = append(f.Unknown, "check.scheduled"), append(f.Skipped, jobs.problems...)
		return f, nil
	}
	out.Check["scheduled"] = facts.Setting{Value: run.verdict, Explicit: run.source != "", Source: withPlace(run.why, run.source)}
	return f, nil
}

// withPlace puts the place after a reason.
func withPlace(why, source string) string {
	switch {
	case why == "":
		return source
	case source == "":
		return why
	}
	return why + " (" + source + ")"
}

// auditTool says whether AIDE compares the contents of a program.
func (c *aideConfig) auditTool(name string) (tool AIDEAuditTool, problem string) {
	tool.Path = name
	// AIDE follows no links: it looks at the place where the file is, and of a link only at where it leads.
	dir := hostfs.RealPath(c.fsys, path.Dir(name), nil)
	if dir == "" {
		dir = path.Dir(name)
	}
	if fi, err := c.fsys.Lstat(path.Join(dir, path.Base(name))); err == nil && !fi.IsRegular() || err != nil && !hostfs.IsMissing(err) {
		return tool, name + " is not a regular file, or vmsctl cannot look at it"
	}
	cover := c.covers(path.Join(dir, path.Base(name)))
	sha512 := aideAttr("sha512")
	switch {
	case cover.problem != "":
		return tool, cover.problem
	case cover.rule == nil:
		tool.Source = "no line of " + aideConfFile + " selects it"
	case cover.out != nil:
		tool.Source = "left out by " + cover.out.source
	case cover.rule.attrs&sha512 == 0:
		tool.Source = "without sha512 in " + cover.rule.source
	case c.notReported()&sha512 != 0:
		tool.Source = "a changed sha512 is in no report (report_ignore_changed_attrs), " + cover.rule.source
	case cover.rule.attrs&aideAttr("growing") != 0:
		tool.Source = "what is added to the file is not reported (growing), " + cover.rule.source
	default:
		tool.Compared, tool.Source = true, cover.rule.source
	}
	return tool, ""
}

// installedRPM is the version and the release of a package in the rpm database, "" when it is not installed or the target has no such database.
func installedRPM(ctx context.Context, fsys hostfs.FS, name string) (string, error) {
	for _, rdb := range rpmDatabases {
		if _, err := fsys.Stat(rdb.path); hostfs.IsMissing(err) {
			continue
		} else if err != nil {
			return "", err
		}
		if rdb.parse == nil {
			return "", fmt.Errorf("%s: reading this rpm database format is not supported yet", rdb.path)
		}
		packages, err := rpmPackages(ctx, fsys, rdb)
		if err != nil {
			return "", err
		}
		if i := slices.IndexFunc(packages, func(p rpmPackage) bool { return p.name == name }); i >= 0 {
			return packages[i].fullVersion(), nil
		}
		return "", nil
	}
	return "", nil
}
