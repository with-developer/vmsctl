package collect

import (
	"bytes"
	"encoding/binary"
	"errors"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

// gvdb is a hash table in a GVDB file, the format of dconf's databases and of the compiled schemas of GSettings. Values are looked up by their name, as dconf does; nothing lists
// what a file has. The files can come from an image, so every offset is checked, nothing is copied but the value that is asked for, and a lookup ends after gvdbMaxSame entries with
// the hash of its name.
type gvdb struct {
	data    []byte
	order   binary.ByteOrder // of the values; everything else is little-endian
	bloom   []byte
	shift   uint32
	buckets []byte
	items   []byte
}

const (
	gvdbItem    = 24         // bytes of an entry
	gvdbNone    = 0xffffffff // the parent of an entry without one
	gvdbMaxSame = 64
	gvdbMaxList = 100 // strings of a value
)

var errGVDB = errors.New("not a database that dconf can read")

// openGVDB reads the header of a file and its first table.
func openGVDB(data []byte) (*gvdb, error) {
	if len(data) < 24 {
		return nil, errGVDB
	}
	g := &gvdb{data: data}
	switch string(data[:8]) {
	case "GVariant":
		g.order = binary.LittleEndian
	case "raVGtnai": // the same two numbers, written by a big-endian machine
		g.order = binary.BigEndian
	default:
		return nil, errGVDB
	}
	if binary.LittleEndian.Uint32(data[8:]) != 0 { // the version
		return nil, errGVDB
	}
	return g.table(data[16:24])
}

// at is the part of the file that a pointer (its start and its end) names.
func (g *gvdb) at(pointer []byte, align uint32) ([]byte, error) {
	start, end := binary.LittleEndian.Uint32(pointer), binary.LittleEndian.Uint32(pointer[4:])
	if start > end || uint64(end) > uint64(len(g.data)) || start%align != 0 {
		return nil, errGVDB
	}
	return g.data[start:end], nil
}

// table reads the header of a table.
func (g *gvdb) table(pointer []byte) (*gvdb, error) {
	part, err := g.at(pointer, 4)
	if err != nil {
		return nil, err
	}
	if len(part) < 8 {
		return nil, errGVDB
	}
	blooms, buckets := binary.LittleEndian.Uint32(part), binary.LittleEndian.Uint32(part[4:])
	t := &gvdb{data: g.data, order: g.order, shift: blooms >> 27}
	blooms &= 1<<27 - 1
	part = part[8:]
	if uint64(blooms)*4+uint64(buckets)*4 > uint64(len(part)) {
		return nil, errGVDB
	}
	t.bloom, part = part[:blooms*4], part[blooms*4:]
	t.buckets, t.items = part[:buckets*4], part[buckets*4:]
	if len(t.items)%gvdbItem != 0 {
		return nil, errGVDB
	}
	return t, nil
}

// find returns the pointer of the entry with a name and a type ('v' a value, 'H' a table), nil when there is none.
func (g *gvdb) find(name string, kind byte) ([]byte, error) {
	number := func(table []byte, i int) int { return int(binary.LittleEndian.Uint32(table[i*4:])) }
	buckets, items := len(g.buckets)/4, len(g.items)/gvdbItem
	if buckets == 0 || items == 0 {
		return nil, nil
	}
	hash := uint32(5381)
	for i := range len(name) {
		hash = hash*33 + uint32(name[i]) // GVDB takes a signed char: the names that are looked up are all ASCII
	}
	if words := len(g.bloom) / 4; words > 0 {
		mask := uint32(1)<<(hash&31) | uint32(1)<<(hash>>g.shift&31)
		if binary.LittleEndian.Uint32(g.bloom[int(hash/32)%words*4:])&mask != mask {
			return nil, nil
		}
	}
	bucket := int(hash) % buckets
	first, last := number(g.buckets, bucket), items
	if bucket+1 < buckets {
		last = min(last, number(g.buckets, bucket+1))
	}
	same := 0
	for i := first; i < last; i++ {
		item := g.items[i*gvdbItem:][:gvdbItem]
		if binary.LittleEndian.Uint32(item) != hash {
			continue
		}
		if same++; same > gvdbMaxSame {
			return nil, errGVDB
		}
		ok, err := g.named(item, name)
		if err != nil {
			return nil, err
		}
		if ok && item[14] == kind {
			return item[16:24], nil
		}
	}
	return nil, nil
}

// named says whether an entry has a name: its own part of it is the end, that of its parent is before it, and so on.
func (g *gvdb) named(item []byte, name string) (bool, error) {
	for {
		start, size := binary.LittleEndian.Uint32(item[8:]), uint32(binary.LittleEndian.Uint16(item[12:]))
		if uint64(start)+uint64(size) > uint64(len(g.data)) {
			return false, errGVDB
		}
		part := g.data[start : start+size]
		if len(part) > len(name) || name[len(name)-len(part):] != string(part) {
			return false, nil
		}
		name = name[:len(name)-len(part)]
		parent := binary.LittleEndian.Uint32(item[4:])
		if parent == gvdbNone {
			return name == "", nil
		}
		if len(part) == 0 || uint64(parent) >= uint64(len(g.items)/gvdbItem) { // each step takes away a part of the name, so this ends
			return false, nil
		}
		item = g.items[parent*gvdbItem:][:gvdbItem]
	}
}

// sub returns the table with a name, nil when there is none.
func (g *gvdb) sub(name string) (*gvdb, error) {
	pointer, err := g.find(name, 'H')
	if pointer == nil || err != nil {
		return nil, err
	}
	return g.table(pointer)
}

// value returns the value with a name and its type, "" when there is none.
func (g *gvdb) value(name string) (data []byte, kind string, err error) {
	pointer, err := g.find(name, 'v')
	if pointer == nil || err != nil {
		return nil, "", err
	}
	data, err = g.at(pointer, 8)
	if err != nil {
		return nil, "", err
	}
	i := bytes.LastIndexByte(data, 0) // the type is after the last NUL
	if i < 0 || i == len(data)-1 {
		return nil, "", errGVDB
	}
	return data[:i], string(data[i+1:]), nil
}

// gvariant reads a value of one of the types that the settings here have: a bool ("b"), a number ("u"), a string ("s") or a list of strings ("as").
func gvariant(data []byte, kind string, order binary.ByteOrder) ([]string, error) {
	switch kind {
	case "b":
		if len(data) == 1 && data[0] <= 1 {
			return []string{strconv.FormatBool(data[0] == 1)}, nil
		}
	case "u":
		if len(data) == 4 {
			return []string{strconv.FormatUint(uint64(order.Uint32(data)), 10)}, nil
		}
	case "s":
		if n := len(data) - 1; n >= 0 && bytes.IndexByte(data, 0) == n && utf8.Valid(data) {
			return []string{string(data[:n])}, nil
		}
	case "as":
		if len(data) == 0 {
			return []string{}, nil
		}
		size := gvariantOffset(len(data))
		table := gvariantUint(data[len(data)-size:]) // where the ends of the strings are listed: the end of the last one
		if table > len(data) || (len(data)-table)%size != 0 || (len(data)-table)/size > gvdbMaxList {
			return nil, errGVDB
		}
		list, start := []string{}, 0
		for ends := range slices.Chunk(data[table:], size) {
			end := gvariantUint(ends)
			if end < start || end > table {
				return nil, errGVDB
			}
			one, err := gvariant(data[start:end], "s", order)
			if err != nil {
				return nil, err
			}
			list, start = append(list, one...), end
		}
		return list, nil
	}
	return nil, errGVDB
}

// gvariantFirst reads the first member of a tuple, as the compiled schemas have the default of a key: (b), or (s(yau)) with what else is known of the key.
func gvariantFirst(data []byte, tuple, kind string, order binary.ByteOrder) ([]string, error) {
	rest, ok := strings.CutPrefix(tuple, "("+kind)
	if !ok {
		return nil, errGVDB
	}
	end := map[string]int{"b": 1, "u": 4}[kind]
	switch {
	case end > 0:
	case rest == ")": // it is the only one, and has no offset
		end = len(data)
	default:
		size := gvariantOffset(len(data))
		if len(data) < size {
			return nil, errGVDB
		}
		if end = gvariantUint(data[len(data)-size:]); end > len(data)-size {
			return nil, errGVDB
		}
	}
	if end > len(data) {
		return nil, errGVDB
	}
	return gvariant(data[:end], kind, order)
}

// gvariantOffset is how many bytes an offset in a value of a size has.
func gvariantOffset(size int) int {
	switch {
	case size <= 0xff:
		return 1
	case size <= 0xffff:
		return 2
	}
	return 4
}

// gvariantUint reads an offset. Offsets are little-endian on every machine.
func gvariantUint(b []byte) int {
	n := 0
	for i, c := range b {
		n |= int(c) << (8 * i)
	}
	return n
}
