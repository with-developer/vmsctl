package collect

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"reflect"
	"strings"

	"github.com/with-developer/vmsctl/internal/engine"
	"github.com/with-developer/vmsctl/internal/hostfs"
)

const useraddFile = "/etc/default/useradd"

// Useradd are the `useradd` facts: what /etc/default/useradd, the defaults of the program useradd, gives to new accounts.
type Useradd struct {
	// Present is false when the file does not exist.
	Present bool `json:"present"`
	// Inactive are the lines that set INACTIVE, the days after which an account whose password has expired is disabled. useradd uses the
	// last of them. Without a line there is one element for the default, that no account is disabled.
	Inactive []UseraddDays `json:"inactive"`
}

// UseraddDays is a line with a number of days.
type UseraddDays struct {
	// Days is -1 for no limit, and for a value that useradd does not take: it uses -1 then.
	Days int64 `json:"days"`
	// Valid is false for a value that useradd does not take, such as "35 # days".
	Valid bool `json:"valid"`
	// Explicit is false for the default.
	Explicit bool   `json:"explicit"`
	Source   string `json:"source"`
}

type useraddCollector struct{}

func (useraddCollector) Name() string          { return "useradd" }
func (useraddCollector) Version() int          { return 1 }
func (useraddCollector) Access() engine.Access { return engine.AccessFilesystem }
func (useraddCollector) Type() reflect.Type    { return reflect.TypeFor[Useradd]() }

func (useraddCollector) Collect(_ context.Context, h *hostfs.Host) (engine.Facts, error) {
	u := &Useradd{Present: true}
	data, err := h.FS.ReadFile(useraddFile)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		u.Present = false
	case err != nil:
		return engine.Facts{}, err
	}
	if u.Inactive = useraddInactive(string(data)); len(u.Inactive) == 0 {
		u.Inactive = []UseraddDays{{Days: -1, Valid: true, Source: "default (useradd(8))"}}
	}
	return engine.Facts{Value: u, Complete: true}, nil
}

// useraddLine is what useradd reads at a time, with the end of the line: a longer line is several to it.
const useraddLine = 1023

// useraddInactive reads the lines for INACTIVE as get_defaults of useradd.c (shadow-utils 4.9) does: the name begins the line, in capitals,
// and what is after "=" is a number as strtol reads it in base 0, with nothing behind it.
func useraddInactive(data string) []UseraddDays {
	var out []UseraddDays
	n := 0
	for line := range strings.Lines(data) {
		n++
		for ; line != ""; line = line[min(len(line), useraddLine):] {
			text, _, _ := strings.Cut(line[:min(len(line), useraddLine)], "\x00")
			value, ok := strings.CutPrefix(strings.TrimSuffix(text, "\n"), "INACTIVE=")
			if !ok {
				continue
			}
			d := UseraddDays{Explicit: true, Source: fmt.Sprintf("%s:%d", useraddFile, n)}
			if d.Days, d.Valid = parseCLong(strings.TrimLeft(value, asciiSpace)); !d.Valid || d.Days < -1 {
				d.Days, d.Valid = -1, false
			}
			out = append(out, d)
		}
	}
	return out
}
