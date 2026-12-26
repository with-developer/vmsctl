package collect

import (
	"errors"
	"path"
	"slices"
	"strconv"
	"strings"

	"github.com/with-developer/vmsctl/internal/facts"
	"github.com/with-developer/vmsctl/internal/hostfs"
)

// openssl looks for the line of openssl.cnf that includes the crypto policy, in the section that OpenSSL uses for the defaults of TLS: openssl_conf names a section, whose ssl_conf
// names one, whose system_default names it (config(5)). In another section the line does nothing.
func (c *cryptoReader) openssl() {
	const name = "openssl"
	r := &opensslReader{fsys: c.fsys, section: "default", values: map[[2]string]string{}}
	err := r.file(opensslConf, 0)
	switch {
	case hostfs.IsMissing(err):
		c.facts.Uses[name] = facts.Setting{Value: "no", Explicit: true, Source: opensslConf + " does not exist"}
		return
	case err != nil:
		c.unknown(err, "uses."+name)
		return
	}
	if len(r.policy) == 0 {
		c.facts.Uses[name] = facts.Setting{Value: "no", Explicit: true, Source: opensslConf + " does not include it"}
		return
	}
	section := "default"
	for _, key := range []string{"openssl_conf", "ssl_conf", "system_default"} {
		value := r.values[[2]string{section, key}]
		if strings.Contains(value, "$") {
			c.unknown(errors.New(opensslConf+": "+key+" has a variable"), "uses."+name)
			return
		}
		section = value
	}
	for _, p := range r.policy {
		if section != "" && p.section == section {
			c.facts.Uses[name] = facts.Setting{Value: "yes", Explicit: true, Source: opensslConf + ":" + strconv.Itoa(p.line)}
			return
		}
	}
	c.facts.Uses[name] = facts.Setting{Value: "no", Explicit: true, Source: opensslConf + ":" + strconv.Itoa(r.policy[0].line) + " includes it in a section that OpenSSL does not use for TLS"}
}

// opensslReader reads what openssl.cnf assigns, and the files that it includes.
type opensslReader struct {
	fsys    hostfs.FS
	section string
	values  map[[2]string]string // by section and name; the last one counts
	policy  []struct {
		section string
		line    int
	}
	files int
}

// The most files that are read, and the most levels of includes.
const (
	opensslMaxFiles = 200
	opensslMaxDepth = 8
)

func (r *opensslReader) file(name string, depth int) error {
	if r.files++; r.files > opensslMaxFiles || depth > opensslMaxDepth {
		return errors.New(opensslConf + " includes too many files")
	}
	data, err := r.fsys.ReadFile(name)
	if err != nil {
		return err
	}
	for _, l := range opensslLines(data) {
		text := l.text
		if rest, ok := strings.CutPrefix(text, ".include"); ok && rest != "" && strings.ContainsAny(rest[:1], "= \t") {
			rest = trimASCII(strings.TrimPrefix(trimASCII(rest), "="))
			if err := r.include(strings.Trim(rest, `"'`), l.line, depth); err != nil {
				return err
			}
			continue
		}
		if rest, ok := strings.CutPrefix(text, "["); ok {
			section, _, _ := strings.Cut(rest, "]")
			r.section = trimASCII(section)
			continue
		}
		key, value, ok := strings.Cut(text, "=")
		if !ok {
			continue
		}
		section, key := r.section, trimASCII(key)
		if of, name, ok := strings.Cut(key, "::"); ok {
			section, key = of, name
		}
		switch key {
		case "openssl_conf", "ssl_conf", "system_default":
			r.values[[2]string{section, key}] = strings.Trim(trimASCII(value), `"'`)
		}
	}
	return nil
}

// include reads a file, or the files of a directory that end in .cnf or .conf. One that is not there is passed over.
func (r *opensslReader) include(name string, line, depth int) error {
	if depth == 0 && name == cryptoBackEnds+"/opensslcnf.config" {
		r.policy = append(r.policy, struct {
			section string
			line    int
		}{r.section, line})
		return nil
	}
	if strings.Contains(name, "$") || !path.IsAbs(name) {
		return errors.New(opensslConf + ": an include names a file by a variable or without its directory")
	}
	name = path.Clean(name)
	fi, err := r.fsys.Stat(name)
	switch {
	case hostfs.IsMissing(err):
		return nil
	case err != nil:
		return err
	case !fi.IsDir():
		return r.file(name, depth+1)
	}
	entries, err := r.fsys.ReadDir(name)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if ext := path.Ext(e.Name()); slices.Contains([]string{".cnf", ".conf"}, ext) && hostfs.RegularFile(r.fsys, e) {
			if err := r.file(e.Path, depth+1); err != nil {
				return err
			}
		}
	}
	return nil
}

// opensslLines returns the lines without comments and empty ones. As OpenSSL does, a line that ends in one backslash takes the next to it before comments are taken away: what
// follows a comment that ends so is a comment too.
func opensslLines(data []byte) (out []textLine) {
	n, start, text := 0, 1, ""
	add := func() {
		text, _, _ = strings.Cut(text, "#")
		if text = trimASCII(text); text != "" {
			out = append(out, textLine{text, start})
		}
		text = ""
	}
	for line := range strings.Lines(string(data)) {
		if n++; text == "" {
			start = n
		}
		text += strings.TrimRight(line, "\r\n")
		if strings.HasSuffix(text, `\`) && !strings.HasSuffix(text, `\\`) {
			text = text[:len(text)-1]
			continue
		}
		add()
	}
	add()
	return out
}
