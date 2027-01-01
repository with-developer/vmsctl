package collect

import (
	"bytes"
	"context"
	"fmt"
	"reflect"
	"strings"

	"github.com/with-developer/vmsctl/internal/engine"
	"github.com/with-developer/vmsctl/internal/facts"
	"github.com/with-developer/vmsctl/internal/hostfs"
)

// OpenSC are the `opensc` facts: which smart cards OpenSC looks for.
type OpenSC struct {
	// Present is true when /usr/bin/opensc-tool is installed.
	Present bool `json:"present"`
	// Settings has card_driver, which driver the list card_drivers of /etc/opensc.conf begins with, as `opensc-tool --get-conf-entry app:default:card_drivers` prints it: "cac" for the one of the Common Access Card, "other" for any other, and "" without a list (OpenSC then tries all that it has). The source has the line, or why OpenSC uses no line.
	Settings map[string]facts.Setting `json:"settings"`
}

const openscConf = "/etc/opensc.conf"

type openscCollector struct{}

func (openscCollector) Name() string          { return "opensc" }
func (openscCollector) Version() int          { return 1 }
func (openscCollector) Access() engine.Access { return engine.AccessFilesystem }
func (openscCollector) Type() reflect.Type    { return reflect.TypeFor[OpenSC]() }

func (openscCollector) Collect(_ context.Context, h *hostfs.Host) (engine.Facts, error) {
	out := &OpenSC{Settings: map[string]facts.Setting{}}
	f := engine.Facts{Value: out, Complete: true}
	if _, err := h.FS.Stat("/usr/bin/opensc-tool"); hostfs.IsMissing(err) {
		return f, nil
	} else if err != nil {
		return f, err
	}
	out.Present = true
	set := facts.Setting{Source: "no line of " + openscConf + " sets card_drivers in app default"}
	data, err := h.FS.ReadFile(openscConf)
	switch {
	case hostfs.IsMissing(err):
		out.Settings["card_driver"] = set
		return f, nil
	case err != nil:
		return f, err
	case bytes.IndexByte(data, 0) >= 0:
		f.Unknown, f.Skipped = []string{"settings"}, []string{openscConf + " has a zero byte"}
		return f, nil
	}
	p := &scParser{block: &scBlock{}, line: 1}
	root := p.block
	p.parse(data)
	if p.refused != 0 {
		set.Source = fmt.Sprintf("OpenSC uses nothing of %s, as it does not take line %d", openscConf, p.refused)
	} else if driver, line := root.cardDriver(); line != 0 {
		set = facts.Setting{Value: "other", Explicit: true, Source: fmt.Sprintf("%s:%d", openscConf, line)}
		if driver == "cac" {
			set.Value = driver
		}
	}
	out.Settings["card_driver"] = set
	return f, nil
}

// cardDriver is the first driver in the list of the first block "app default", and its line.
func (b *scBlock) cardDriver() (driver string, line int) {
	for _, app := range b.items {
		if app.kind != scIsBlock || asciiLower(app.key) != "app" || asciiLower(app.block.names[0]) != "default" {
			continue
		}
		if item := app.block.values["card_drivers"]; item != nil && len(item.values) > 0 {
			return item.values[0], item.line
		}
		return "", 0
	}
	return "", 0
}

// asciiLower makes the letters of ASCII small, and only those, as OpenSC compares names.
func asciiLower(s string) string {
	return strings.Map(func(c rune) rune {
		if 'A' <= c && c <= 'Z' {
			c += 'a' - 'A'
		}
		return c
	}, s)
}

// What follows reads a file as the parser of OpenSC does (scconf, 0.23), with what it makes of mistakes: a semicolon that is not there is no mistake, and a
// comment between a key and its value is one.
//
// scItem is something in a block.
type scItem struct {
	kind   int
	key    string
	values []string
	block  *scBlock
	line   int // of the first value
}

const (
	scIsComment = iota
	scIsBlock
	scIsValue
)

type scBlock struct {
	parent *scBlock
	names  []string
	items  []*scItem
	values map[string]*scItem // those of scIsValue, by their keys in lower case
}

const (
	scKey   = 1 << iota // a key was read
	scValue             // and a =
	scSet               // and something after it
)

const scMaxDepth = 16

type scParser struct {
	block   *scBlock
	current *scItem
	state   int
	key     string
	names   []string
	line    int
	depth   int
	newline bool // the last thing was the end of a line
	refused int  // the line that OpenSC refuses the file for
}

func (p *scParser) parse(data []byte) {
	for i := 0; i < len(data) && p.refused == 0; {
		c := data[i]
		until := func(end string) string {
			n := bytes.IndexAny(data[i+1:], end)
			if n < 0 {
				n = len(data) - i - 1
			}
			text := string(data[i : i+1+n])
			i += 1 + n
			return text
		}
		switch c {
		case '\n':
			i++
			if p.newline {
				p.add(scIsComment)
			}
			p.newline = true
			p.line++
			continue
		case ' ', '\t', '\r':
			i++
			continue
		case '#':
			until("\r\n")
			p.add(scIsComment)
		case ',', '{', '}', '=', ';':
			i++
			p.sign(c)
		case '"':
			text := until("\"\r\n")[1:]
			if i == len(data) { // without an end it is another word
				p.word(text + "\xff")
				break
			}
			if data[i] != '"' {
				text += string(data[i])
			}
			p.word(text)
			if data[i] == '\n' {
				p.line++
			}
			i++
		default:
			p.word(until(";, \t\r\n"))
		}
		p.newline = false
	}
}

func (p *scParser) refuse() { p.refused = p.line }

func (p *scParser) reset() { p.state, p.key, p.names = 0, "", nil }

// add puts an item in the block, with the key that was read last. A key that the block has already goes on with the same item.
func (p *scParser) add(kind int) {
	if kind != scIsComment && p.key == "" { // a comment took it, and OpenSC crashes when it looks for a key
		p.refuse()
	}
	if kind == scIsValue {
		key := asciiLower(p.key)
		if item := p.block.values[key]; item != nil {
			p.current, p.key = item, ""
			return
		}
		if p.block.values == nil {
			p.block.values = map[string]*scItem{}
		}
		defer func() { p.block.values[key] = p.current }()
	}
	p.current = &scItem{kind: kind, key: p.key}
	p.key = ""
	p.block.items = append(p.block.items, p.current)
}

func (p *scParser) word(text string) {
	if p.state == scValue|scSet { // without the semicolon
		p.reset()
	}
	switch {
	case p.state == 0:
		p.key, p.state = text, scKey
	case p.state == scKey:
		p.names, p.state = append(p.names, text), scKey|scSet
	case p.state == scValue && p.current.kind == scIsValue:
		if p.state |= scSet; len(p.current.values) == 0 {
			p.current.line = p.line
		}
		p.current.values = append(p.current.values, text)
	default:
		p.refuse()
	}
}

func (p *scParser) sign(c byte) {
	if (c == ',' || c == '{') && p.depth >= scMaxDepth {
		p.refuse()
		return
	}
	switch c {
	case '{':
		if p.state&scKey == 0 {
			p.refuse()
			return
		}
		p.depth++
		p.add(scIsBlock)
		names := p.names
		if len(names) == 0 {
			names = []string{""}
		}
		p.current.block = &scBlock{parent: p.block, names: names}
		p.block = p.current.block
		p.reset()
	case '}':
		p.depth--
		if p.state != 0 && p.state != scValue|scSet || p.block.parent == nil {
			p.refuse()
			return
		}
		p.reset()
		p.block = p.block.parent
	case ',':
		if p.state&(scKey|scValue) == 0 {
			p.refuse()
			return
		}
		p.state &^= scSet
	case '=':
		if p.state&scKey == 0 {
			p.refuse()
			return
		}
		p.add(scIsValue)
		p.state = scValue
	case ';':
		p.reset()
	}
}
