// SPDX-License-Identifier: MIT
// Route A read-only metadata extension for the pinned go-apfs Reader.
// The fixed inode layout and extended-field constants are defined by types/j.go
// and types/xf.go in that dependency. No on-disk metadata is synthesized.
package apfs

import (
	"bytes"
	"fmt"
	"io"
	"io/fs"
	"slices"
	"strings"

	"github.com/blacktop/go-apfs/types"
)

// InodeMetadata retains both interpreted fields and the complete original
// inode value, including extended fields not needed by the archive writer.
type InodeMetadata struct {
	ID, ParentID, PrivateID                                      uint64
	CreateTime, ModTime, ChangeTime, AccessTime                  uint64
	InternalFlags                                                uint64
	NchildrenOrNlink, ProtectionClass, WriteGeneration, BSDFlags uint32
	UID, GID                                                     uint32
	RawMode                                                      uint16
	Mode                                                         fs.FileMode
	LogicalSize                                                  uint64
	Rdev                                                         *uint32
	RawInode                                                     []byte
}

func decodeInodeMetadata(id uint64, inode []byte) (InodeMetadata, error) {
	if len(inode) < 92 {
		return InodeMetadata{}, fmt.Errorf("APFS inode %d has no complete fixed value", id)
	}
	size, err := dstreamSize(inode)
	if err != nil {
		return InodeMetadata{}, err
	}
	m := InodeMetadata{
		ID: id, ParentID: le.Uint64(inode), PrivateID: le.Uint64(inode[8:]),
		CreateTime: le.Uint64(inode[16:]), ModTime: le.Uint64(inode[24:]),
		ChangeTime: le.Uint64(inode[32:]), AccessTime: le.Uint64(inode[40:]),
		InternalFlags: le.Uint64(inode[48:]), NchildrenOrNlink: le.Uint32(inode[56:]),
		ProtectionClass: le.Uint32(inode[60:]), WriteGeneration: le.Uint32(inode[64:]),
		BSDFlags: le.Uint32(inode[68:]), UID: le.Uint32(inode[72:]), GID: le.Uint32(inode[76:]),
		RawMode: le.Uint16(inode[80:]), Mode: inodeMode(inode), LogicalSize: size,
		RawInode: bytes.Clone(inode),
	}
	if len(inode) > 92 {
		count := int(le.Uint16(inode[92:]))
		position := 96 + count*4
		for i := range count {
			length := int(le.Uint16(inode[98+i*4:]))
			if length > len(inode)-position {
				return InodeMetadata{}, io.ErrUnexpectedEOF
			}
			if inode[96+i*4] == byte(types.INO_EXT_TYPE_RDEV) {
				if length != 4 || m.Rdev != nil {
					return InodeMetadata{}, fmt.Errorf("invalid or duplicate APFS rdev field")
				}
				value := le.Uint32(inode[position:])
				m.Rdev = &value
			}
			position += (length + 7) &^ 7
		}
	}
	return m, nil
}

// StatID requires an actual, unique inode record. A missing directory is not
// silently turned into an empty directory by ReadDirID's lookup semantics.
func (r *Reader) StatID(id uint64) (InodeMetadata, error) {
	records, err := r.records(id, false)
	if err != nil {
		return InodeMetadata{}, err
	}
	var inode []byte
	for _, rec := range records {
		if rec.kind() != kindInode {
			continue
		}
		if inode != nil {
			return InodeMetadata{}, fmt.Errorf("duplicate APFS inode %d", id)
		}
		inode = rec.value
	}
	return decodeInodeMetadata(id, inode)
}

// XattrFile exposes original bytes, including compression metadata and ACLs.
// Stream-backed attributes remain streaming; the caller need not allocate an
// entire resource fork. Names and flags are original on-disk values.
type XattrFile struct {
	Name  string
	Flags uint16
	*File
}

func (r *Reader) XattrsID(id uint64) ([]XattrFile, error) {
	records, err := r.records(id, false)
	if err != nil {
		return nil, err
	}
	var result []XattrFile
	seen := map[string]bool{}
	for _, rec := range records {
		if rec.kind() != kindXattr {
			continue
		}
		name, x, err := parseXattr(rec)
		if err != nil {
			return nil, err
		}
		if name == "" || strings.ContainsRune(name, 0) || seen[name] {
			return nil, fmt.Errorf("invalid or duplicate APFS xattr name")
		}
		seen[name] = true
		var file *File
		switch x.flags & (xattrEmbedded | xattrStream) {
		case xattrEmbedded:
			file = &File{ReaderAt: bytes.NewReader(x.data), Size: int64(len(x.data))}
		case xattrStream:
			file, err = r.streamFile(x)
			if err != nil {
				return nil, err
			}
		default:
			return nil, fmt.Errorf("ambiguous or absent APFS xattr storage")
		}
		result = append(result, XattrFile{Name: name, Flags: x.flags, File: file})
	}
	slices.SortFunc(result, func(a, b XattrFile) int { return strings.Compare(a.Name, b.Name) })
	return result, nil
}

// ContainerSize is the validated APFS block count, not the outer UDIF size.
func (r *Reader) ContainerSize() int64 { return r.size }

// SealedVolume reports a format flag, never a verified root-of-trust claim.
func (r *Reader) SealedVolume() bool { return r.sealed }

// directoryRecordName follows the volume's declared name format. A plain
// j_drec_key has a uint16 length and a name at +10; the hashed form has the
// uint32 length/hash word and a name at +12. Guessing from key bytes confuses
// valid case-sensitive, normalization-sensitive APFS volumes with corruption.
func directoryRecordName(rec record, hashed bool) ([]byte, error) {
	offset := 10
	if hashed {
		offset = 12
	}
	if len(rec.key) < offset || len(rec.value) < 18 {
		return nil, fmt.Errorf("short APFS directory record")
	}
	length := int(le.Uint16(rec.key[8:]))
	if hashed {
		length = int(le.Uint32(rec.key[8:]) & types.J_DREC_LEN_MASK)
	}
	if length > len(rec.key)-offset {
		return nil, io.ErrUnexpectedEOF
	}
	name := bytes.TrimSuffix(rec.key[offset:offset+length], []byte{0})
	if len(name) == 0 || string(name) == "." || string(name) == ".." || bytes.ContainsAny(name, "/\x00") {
		return nil, fmt.Errorf("unsafe APFS name %q", name)
	}
	return name, nil
}
