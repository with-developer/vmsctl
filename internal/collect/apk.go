package collect

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"strings"

	"github.com/with-developer/vmsctl/internal/engine"
	"github.com/with-developer/vmsctl/internal/hostfs"
)

// apkDatabases are the places of apk's database of installed packages. apk
// itself reads the first; on a system with /usr merged /lib is a link and the
// second is the same file. The third holds what is installed on a separate
// volume (OpenWrt).
var apkDatabases = []string{"/lib/apk/db/installed", "/usr/lib/apk/db/installed", "/lib/apk/db-uvol/installed"}

// maxApkPackages is the most packages a database may list. All of Alpine's
// repositories hold some tens of thousands; a hostile file could otherwise
// turn its few bytes per package into much more memory.
const maxApkPackages = 200_000

// apkPackage is one stanza of an apk database.
type apkPackage struct {
	name, version, arch string
	broken              bool
	line                int
}

// readApk reads the first apk database that lists something. Another one with
// other contents has packages that are not in the list, which is incomplete then.
func readApk(_ context.Context, fsys hostfs.FS) (string, engine.Facts, error) {
	var db, empty string
	var data []byte
	var skipped []string
	for _, name := range apkDatabases {
		d, err := readBig(fsys, name)
		switch {
		case errors.Is(err, fs.ErrNotExist):
		case err != nil:
			return "", engine.Facts{}, err
		case len(bytes.TrimSpace(d)) == 0:
			empty = name
		case db == "":
			db, data = name, d
		case !bytes.Equal(data, d):
			// The same file by another path, when apk replaced it in between?
			if again, err := readBig(fsys, db); err == nil && bytes.Equal(again, d) {
				data = d
				continue
			}
			skipped = append(skipped, fmt.Sprintf("%s: another apk database than %s, not read", name, db))
		}
	}
	if db == "" {
		db = empty // "" when there is none
	}
	if db == "" {
		return "", engine.Facts{}, nil
	}
	pkgs, err := parseApk(data)
	if err != nil {
		return "", engine.Facts{}, fmt.Errorf("%s: %w", db, err)
	}
	p := &Packages{Manager: "apk", Installed: map[string][]Package{}}
	for _, pkg := range pkgs {
		state := "installed"
		if pkg.broken {
			state = "broken"
		}
		p.Installed[pkg.name] = append(p.Installed[pkg.name],
			Package{Version: pkg.version, Arch: pkg.arch, State: state, Source: fmt.Sprintf("%s:%d", db, pkg.line)})
	}
	return db, engine.Facts{Value: p, Complete: len(skipped) == 0, Skipped: skipped}, nil
}

// parseApk reads the stanzas of an apk database: lines of a letter, a colon and
// a value, P (name) and V (version) among them, each stanza ended by an empty
// line. The files of the package are in it too (F, R and their attributes).
//
// Like apk, it refuses a file with anything else in it: a stanza that is cut
// short or runs into the next one would hide a package. apk ends the last
// stanza with an empty line as well, so a file that does not was truncated. (A
// file cut right after a stanza cannot be told from a shorter list, not even by
// apk.)
func parseApk(data []byte) ([]apkPackage, error) {
	var out []apkPackage
	var cur apkPackage // line is 0 between stanzas
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	line := 0
	for sc.Scan() {
		line++
		text := sc.Bytes()
		if len(text) == 0 {
			if cur.line == 0 {
				continue
			}
			if cur.name == "" || cur.version == "" {
				return nil, fmt.Errorf("line %d: a package without a name or a version", cur.line)
			}
			if len(out) == maxApkPackages {
				return nil, fmt.Errorf("more than %d packages", maxApkPackages)
			}
			out = append(out, cur)
			cur = apkPackage{}
			continue
		}
		if len(text) < 2 || text[1] != ':' {
			return nil, fmt.Errorf("line %d: not a field of an apk database", line)
		}
		if cur.line == 0 {
			cur.line = line
		}
		value := text[2:]
		var field *string
		switch text[0] {
		case 'P':
			field = &cur.name
		case 'V':
			field = &cur.version
		case 'A':
			field = &cur.arch
		case 'f': // f: files not all unpacked, s: a script failed, x: extended attributes not set
			cur.broken = cur.broken || bytes.ContainsAny(value, "fsx")
		}
		if field != nil {
			if *field != "" {
				return nil, fmt.Errorf("line %d: a second %c: field in one package", line, text[0])
			}
			*field = strings.TrimSpace(string(value))
		}
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("line %d: %w", line+1, err)
	}
	if cur.line != 0 {
		return nil, fmt.Errorf("line %d: the last package is cut short", cur.line)
	}
	return out, nil
}
