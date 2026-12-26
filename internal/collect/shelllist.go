package collect

import (
	"errors"
	"io/fs"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/with-developer/vmsctl/internal/hostfs"
)

// This file follows what the init file of SDKMAN does: it sources the files that a find lists, and
// adds a directory to PATH for each word of a file. vmsctl reads the directories and the file itself.

// listText starts the text of an array of known elements, each on a line. None is empty; names of files are in any order.
const listText = lostText + "\x07"

var (
	// ($(find "$X/src" "$X/ext" -type f -name 'sdkman-*.sh')), without the .sh until 2020.
	findListRe = regexp.MustCompile("^\\(\\$\\(find((?: \"[^\"`]+\")+) -type f -name '([\\w.*-]+)'\\)\\)$")
	allItemsRe = regexp.MustCompile(`^"\$\{([A-Za-z_]\w*)\[@\]\}"$`)
	readFileRe = regexp.MustCompile("^\\$\\(<(\"[^\"`]+\")\\)$")
	// The path of a file that the shell neither splits nor takes for a pattern.
	plainNameRe = regexp.MustCompile(`^(?:/+[\w.,:+=@%-]+)+$`)
)

// findList returns the array of the files that a find lists, unknown for another value or when they cannot be told.
func (w *pathWalk) findList(st *shellState, value string) string {
	m, ifs := findListRe.FindStringSubmatch(value), w.lookup(st, "IFS")
	if m == nil || ifs[0] != "\n" || len(ifs) > 1 || w.isFunction("find", st) || !slices.Equal(w.lookup(st, "=find"), shellTexts{unsetText}) {
		return lostText
	}
	list := ""
	for _, dir := range strings.SplitAfter(m[1], `" `) {
		for _, text := range w.expand(&st, strings.TrimSpace(dir), false) {
			names, ok := w.find(text, m[2])
			if !ok || !plainNameRe.MatchString(text) {
				return lostText
			}
			list += strings.Join(append(names, ""), "\n")
		}
	}
	if list == "" { // it is not set
		return lostText
	}
	return listText + strings.TrimSuffix(list, "\n")
}

// find returns the files that find dir -type f -name pattern lists, false when they cannot be told.
func (w *pathWalk) find(dir, pattern string) (names []string, ok bool) {
	top, err := w.scanner.fsys.Lstat(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, true
	}
	todo := []hostfs.FileInfo{top}
	for k := 0; err == nil && k < len(todo) && len(todo) <= 10*maxShellFiles; k++ {
		matched, _ := path.Match(pattern, todo[k].Name())
		switch w.spend(maxTestWords); {
		case todo[k].IsDir():
			entries, failed := w.scanner.fsys.ReadDir(todo[k].Path)
			todo, err = append(todo, entries...), failed
		case matched && todo[k].Mode.IsRegular():
			names = append(names, todo[k].Path)
		}
	}
	return names, err == nil && len(todo) <= 10*maxShellFiles && !slices.ContainsFunc(names, func(name string) bool { return !plainNameRe.MatchString(name) })
}

// arrayItems returns the elements of the array that "${X[@]}" gives, false when they are not known.
func (w *pathWalk) arrayItems(st *shellState, raw string) ([]string, bool) {
	m := allItemsRe.FindStringSubmatch(raw)
	if m == nil || len(w.lookup(st, m[1])) > 1 {
		return nil, false
	}
	list, ok := strings.CutPrefix(w.lookup(st, m[1])[0], listText)
	return strings.Split(list, "\n"), ok
}

// notList returns the texts of a variable where it is no array: what $X gives is one element, or none.
func notList(texts shellTexts) shellTexts {
	if slices.ContainsFunc(texts, func(text string) bool { return strings.HasPrefix(text, listText) }) {
		return shellTexts{lostText}
	}
	return texts
}

// readList returns the array that IFS=, read -a X <<< "$Y" sets, false for another command.
func (w *pathWalk) readList(assigned, args, here []shellWord, st *shellState) (string, bool) {
	if len(assigned) != 1 || assigned[0].text != "IFS=," || len(args) != 2 || args[0].text != "-a" || identifierRe.FindString(args[1].raw) != args[1].raw || len(here) != 1 {
		return "", false
	}
	texts := w.expand(&st, here[0].raw, false)
	text, ok := known(texts[0])
	return listText + strings.ReplaceAll(text, ",", "\n"), ok && len(texts) == 1 && !strings.ContainsAny(text, "\\\n") && !slices.Contains(strings.Split(text, ","), "")
}

// content returns the word in the file of X=$(<"file"), when whoever the shell is of can read it.
func (w *pathWalk) content(st *shellState, value string) string {
	texts := w.expand(&st, readFileRe.FindStringSubmatch(value)[1], false)
	if len(texts) == 1 && plainNameRe.MatchString(texts[0]) && (w.root || w.scanner.readByAll(texts[0]) == holds) {
		data, err := w.scanner.fsys.ReadFile(texts[0])
		text := strings.TrimRight(string(data), "\n")
		if w.spend(len(data)); err == nil && len(data) <= maxTextLen && !strings.ContainsAny(text, " \t\n") {
			return plainText(text)
		}
	}
	return unknownText
}

// exportNamed returns st after export "${X}_HOME=$Y", nil when it is not known which variable that is, or it is PATH.
func (w *pathWalk) exportNamed(word shellWord, st *shellState) (out *shellState) {
	for _, text := range w.expand(&st, word.raw, false) {
		name, value, assigned := strings.Cut(text, "=")
		if !assigned || word.raw[0] != '"' || skipQuoted(word.raw) < len(word.raw) || identifierRe.FindString(name) != name || slices.Contains([]string{"PATH", "TMOUT", "BASH_ALIASES"}, name) {
			return nil
		}
		out = w.join(out, w.store(w.set(st, name, shellTexts{value}, ""), "+"+name, shellTexts{"exported"}))
	}
	return out
}
