package collect

import (
	"bytes"
	"cmp"
	"context"
	"fmt"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/with-developer/vmsctl/internal/facts"
	"github.com/with-developer/vmsctl/internal/hostfs"
)

// sshdDefaults are what the servers of the distributions in sshdMeasured use
// for a keyword that nothing sets, as `sshd -T` prints it with an empty
// configuration file: where they differ, sshdOldDefaults has the others. They
// were read from the oldest and the newest package that each distribution has
// had (testdata/sshd/defaults.txt), because a distribution can change a
// default. The lists of algorithms are not here: they change with updates.
var sshdDefaults = map[string]string{
	"allowagentforwarding":    "yes",
	"authenticationmethods":   "any",
	"clientalivecountmax":     "3",
	"clientaliveinterval":     "0",
	"hostbasedauthentication": "no",
	"ignorerhosts":            "yes",
	sshdKbd:                   "yes",
	"logingracetime":          "120",
	"loglevel":                "INFO",
	"maxauthtries":            "6",
	"passwordauthentication":  "yes",
	"permitemptypasswords":    "no",
	"permitrootlogin":         "prohibit-password",
	"permituserenvironment":   "no",
	"usepam":                  "no",
	"x11forwarding":           "no",
}

// sshdOldDefaults are those of Enterprise Linux 7 (OpenSSH 6.4 to 7.4) that
// are not in sshdDefaults, or have another value there.
var sshdOldDefaults = map[string]string{
	sshdChallenge:     "yes",
	"permitrootlogin": "yes",
}

// sshdMeasured are the distributions whose defaults are known, by ID and
// version: the whole VERSION_ID of Ubuntu, major.minor of Alpine Linux and the
// major version of the others. A derived distribution is not here, whatever
// its ID_LIKE says.
var sshdMeasured = map[string]map[string]string{
	"almalinux 9": nil, "almalinux 10": nil, "amzn 2023": nil, "debian 12": nil, "debian 13": nil,
	"rhel 9": nil, "rhel 10": nil, "rocky 9": nil, "rocky 10": nil,
	"ubuntu 22.04": nil, "ubuntu 24.04": nil, "ubuntu 26.04": nil,
	"centos 7": sshdOldDefaults, "rhel 7": sshdOldDefaults,
	"alpine 3.22": {"usepam": ""}, // built without PAM
}

// sshdDefaultsOf returns the defaults of the distribution's own server, or nil
// when they are not known, and how that server splits its lines.
func sshdDefaultsOf(fsys hostfs.FS) (map[string]facts.Setting, sshdSplits) {
	os, err := hostfs.DetectOS(fsys)
	if err != nil || !os.VersionKnown {
		return nil, splitsUnknown
	}
	parts := strings.Split(os.VersionID, ".")
	version := parts[0]
	switch {
	case os.ID == "ubuntu":
		version = os.VersionID
	case os.ID == "alpine" && len(parts) > 1:
		version += "." + parts[1]
	}
	differ, ok := sshdMeasured[os.ID+" "+version]
	if !ok {
		return nil, splitsUnknown
	}
	source := fmt.Sprintf("default (sshd of %s %s)", os.ID, version)
	out := map[string]facts.Setting{}
	for _, values := range []map[string]string{sshdDefaults, differ} {
		for key, value := range values {
			out[key] = facts.Setting{Value: value, Source: source}
			if value == "" {
				delete(out, key)
			}
		}
	}
	if _, old := out[sshdChallenge]; old {
		return out, splitsOld
	}
	return out, splitsNew
}

// sshdVersion is how a program names its version, and older ones that it knows.
var sshdVersion = regexp.MustCompile(`OpenSSH_(\d+)\.(\d+)`)

// maxSSHDPrograms bounds the programs that sshdSplitsOf reads. A root can have many units, each with a large sshd of its own.
const maxSSHDPrograms = 4

// sshdSplitsOf tells by the version in their programs how servers without known defaults split their lines; splitsUnknown when that
// is not there, they differ, they are too many, or nothing is seen to start one of two programs.
func sshdSplitsOf(ctx context.Context, fsys hostfs.FS, servers []sshdServer) sshdSplits {
	all := splitsUnknown
	var read []string
	for _, s := range servers {
		if _, err := fsys.Lstat("/usr/local/sbin/sshd"); s.program == "" && err == nil {
			return splitsUnknown
		}
		program := cmp.Or(s.program, "/usr/sbin/sshd")
		if slices.Contains(read, program) {
			continue
		}
		if len(read) == maxSSHDPrograms || ctx.Err() != nil {
			return splitsUnknown
		}
		data, err := fsys.ReadFile(program)
		if err != nil {
			return splitsUnknown
		}
		newest := 0 // its own one: the others are of clients with a bug
		for _, m := range sshdVersion.FindAllSubmatch(data, -1) {
			major, _ := strconv.Atoi(string(m[1]))
			minor, _ := strconv.Atoi(string(m[2]))
			newest = max(newest, major*100+minor)
		}
		splits := splitsNew
		switch {
		case newest == 0:
			return splitsUnknown
		case newest < 807:
			splits = splitsOld
		}
		if len(read) > 0 && splits != all {
			return splitsUnknown
		}
		all, read = splits, append(read, program)
	}
	return all
}

// packaged reports whether a server is the program where the distribution
// installs it. One that nothing is seen to start could be another build that
// is installed as well, and a script in its place can start it with options.
func (s sshdServer) packaged(fsys hostfs.FS) bool {
	program := s.program
	if program == "" {
		if _, err := fsys.Lstat("/usr/local/sbin/sshd"); err == nil {
			return false
		}
		program = "/usr/sbin/sshd"
	}
	fi, err := fsys.Lstat(program) // a link can lead to another build
	if err != nil || !fi.Mode.IsRegular() || !systemProgram(program) || path.Base(program) != "sshd" {
		return false
	}
	text, err := fsys.ReadFile(program)
	return err == nil && bytes.HasPrefix(text, []byte("\x7fELF"))
}
