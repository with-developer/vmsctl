package collect

import (
	"context"
	"fmt"
	"reflect"
	"regexp"
	"strings"

	"github.com/with-developer/vmsctl/internal/engine"
	"github.com/with-developer/vmsctl/internal/facts"
	"github.com/with-developer/vmsctl/internal/hostfs"
)

const libuserConf = "/etc/libuser.conf"

// Libuser are the `libuser` facts: what /etc/libuser.conf sets for the tools of libuser, such as luseradd and lpasswd.
type Libuser struct {
	// Settings has crypt_style of the section [defaults], the method that new passwords are hashed with, as libuser reads the file: the first of several
	// lines counts, and the names are the same in small and capital letters. Without a line the value is empty and explicit is false. libuser takes
	// ENCRYPT_METHOD of /etc/login.defs then, where the section [import] names that file. A value that is no method of libuser is not shown: the file can have the
	// password of a directory. LIBUSER_CONF in the environment of a tool, which names another file, is not looked at.
	Settings map[string]facts.Setting `json:"settings"`
}

// libuserStyleRe are the methods of libuser 0.64, which has yescrypt besides those of 0.63, and no value.
var libuserStyleRe = regexp.MustCompile(`^(?i:des|md5|blowfish|sha256|sha512|yescrypt|)$`)

type libuserCollector struct{}

func (libuserCollector) Name() string          { return "libuser" }
func (libuserCollector) Version() int          { return 1 }
func (libuserCollector) Access() engine.Access { return engine.AccessFilesystem }
func (libuserCollector) Type() reflect.Type    { return reflect.TypeFor[Libuser]() }

func (libuserCollector) Collect(_ context.Context, h *hostfs.Host) (engine.Facts, error) {
	const style = "crypt_style"
	l := &Libuser{Settings: map[string]facts.Setting{style: {Source: "no line of [defaults] in " + libuserConf + " sets " + style}}}
	data, err := h.FS.ReadFile(libuserConf)
	switch {
	case hostfs.IsMissing(err):
		l.Settings[style] = facts.Setting{Source: libuserConf + " is not there"}
	case err != nil:
		return engine.Facts{}, err
	}
	if value, line := libuserSetting(string(data), "defaults", style); line > 0 {
		if !libuserStyleRe.MatchString(value) {
			value = facts.Invalid("a value that is no known method, and is not shown")
		}
		l.Settings[style] = facts.Setting{Value: value, Explicit: true, Source: fmt.Sprintf("%s:%d", libuserConf, line)}
	}
	return engine.Facts{Value: l, Complete: true}, nil
}

// libuserSetting returns the first value of a key as lib/config.c of libuser 0.63 reads the file, and its line, 0 for none. "#" makes a comment only at
// the start of a line, and a line "[name" without its end is passed over. The file ends at a NUL.
func libuserSetting(data, section, key string) (value string, line int) {
	data, _, _ = strings.Cut(data, "\x00")
	in, n := "", 0
	for text := range strings.Lines(data) {
		n++
		text = strings.Trim(text, asciiSpace)
		if strings.HasPrefix(text, "#") {
			continue
		}
		if name, ok := strings.CutPrefix(text, "["); ok {
			if name, _, ok := strings.Cut(name, "]"); ok {
				in = name
			}
			continue
		}
		name, after, ok := strings.Cut(text, "=")
		if ok && strings.EqualFold(in, section) && strings.EqualFold(strings.Trim(name, asciiSpace), key) {
			return strings.Trim(after, asciiSpace), n
		}
	}
	return "", 0
}
