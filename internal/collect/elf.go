package collect

import (
	"bytes"
	elffile "debug/elf"
	"encoding/binary"
	"errors"
)

// sharedLibrary is what the dynamic linker sees of a library.
type sharedLibrary struct {
	needed []string // the names of the libraries it is linked with (DT_NEEDED)
	loaded [][]byte // the parts of the file that are mapped into memory
}

var errNoLibrary = errors.New("not a shared library that vmsctl can read")

// Limits on a library: real ones have about ten program headers and a few libraries.
const (
	maxProgramHeaders = 128
	maxNeeded         = 256
	maxLibraryName    = 255
)

// readSharedLibrary parses an ELF file by its program headers, as the dynamic linker does. debug/elf goes by the sections, unpacks those
// that are compressed without a limit, and is not made for files that somebody may have built to harm the reader; only its constants are
// used. The result refers to data.
func readSharedLibrary(data []byte) (sharedLibrary, error) {
	var lib sharedLibrary
	if len(data) < elffile.EI_NIDENT || !bytes.HasPrefix(data, []byte(elffile.ELFMAG)) {
		return lib, errNoLibrary
	}
	var order binary.ByteOrder
	switch elffile.Data(data[elffile.EI_DATA]) {
	case elffile.ELFDATA2LSB:
		order = binary.LittleEndian
	case elffile.ELFDATA2MSB:
		order = binary.BigEndian
	default:
		return lib, errNoLibrary
	}
	wide := false
	switch elffile.Class(data[elffile.EI_CLASS]) {
	case elffile.ELFCLASS64:
		wide = true
	case elffile.ELFCLASS32:
	default:
		return lib, errNoLibrary
	}
	// word reads a number of the size of an address, half one of two bytes; ok turns false for one outside the file.
	ok := true
	number := func(at uint64, size uint64) uint64 {
		b, in := part(data, at, size)
		if !in {
			ok = false
			return 0
		}
		switch size {
		case 2:
			return uint64(order.Uint16(b))
		case 4:
			return uint64(order.Uint32(b))
		default:
			return order.Uint64(b)
		}
	}
	// Where the fields are: those of a program header are type, offset, address and size in the file.
	word, phoff, phentsize, phnum := uint64(4), uint64(28), uint64(42), uint64(44)
	fields := [3]uint64{4, 8, 16}
	if wide {
		word, phoff, phentsize, phnum = 8, 32, 54, 56
		fields = [3]uint64{8, 16, 32}
	}
	table, entry, count := number(phoff, word), number(phentsize, 2), number(phnum, 2)
	if !ok || count == 0 || count > maxProgramHeaders {
		return lib, errNoLibrary
	}
	type segment struct {
		address uint64
		data    []byte
	}
	var segments []segment
	var dynamic []byte
	total := 0
	for i := range count {
		at := table + i*entry // it may wrap around; what is there is read as any other place in the file
		kind := number(at, 4)
		offset, address, size := number(at+fields[0], word), number(at+fields[1], word), number(at+fields[2], word)
		if !ok {
			return lib, errNoLibrary
		}
		if kind != uint64(elffile.PT_LOAD) && kind != uint64(elffile.PT_DYNAMIC) {
			continue
		}
		content, in := part(data, offset, size)
		if !in {
			return lib, errNoLibrary
		}
		if kind == uint64(elffile.PT_DYNAMIC) {
			dynamic = content
			continue
		}
		if total += len(content); total > 2*len(data) { // headers that name the same part again and again
			return lib, errNoLibrary
		}
		segments = append(segments, segment{address, content})
		lib.loaded = append(lib.loaded, content)
	}
	if dynamic == nil {
		return lib, errNoLibrary
	}
	read := func(b []byte) uint64 {
		if wide {
			return order.Uint64(b)
		}
		return uint64(order.Uint32(b))
	}
	var names []uint64
	var strtab uint64
	for ; uint64(len(dynamic)) >= 2*word; dynamic = dynamic[2*word:] {
		tag, value := read(dynamic), read(dynamic[word:])
		if tag == uint64(elffile.DT_NULL) {
			break
		}
		switch tag {
		case uint64(elffile.DT_NEEDED):
			names = append(names, value)
		case uint64(elffile.DT_STRTAB):
			strtab = value
		}
	}
	if len(names) > maxNeeded {
		return lib, errNoLibrary
	}
	for _, s := range segments {
		if strtab < s.address || strtab-s.address >= uint64(len(s.data)) {
			continue
		}
		table := s.data[strtab-s.address:]
		for _, name := range names {
			if name >= uint64(len(table)) {
				return lib, errNoLibrary
			}
			text := table[name:]
			end := bytes.IndexByte(text[:min(len(text), maxLibraryName+1)], 0)
			if end < 0 {
				return lib, errNoLibrary
			}
			lib.needed = append(lib.needed, string(text[:end]))
		}
		return lib, nil
	}
	return lib, errNoLibrary
}

// part returns size bytes of data from an offset; false when they are not all there.
func part(data []byte, offset, size uint64) ([]byte, bool) {
	length := uint64(len(data))
	if offset > length || size > length-offset {
		return nil, false
	}
	return data[offset : offset+size], true
}
