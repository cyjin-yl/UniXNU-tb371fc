// SPDX-License-Identifier: MIT
package main

import (
	"archive/tar"
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"path"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	apfs "github.com/blacktop/go-apfs"
	"github.com/blacktop/go-apfs/types"
)

type archiveFS interface {
	StatID(uint64) (apfs.InodeMetadata, error)
	XattrsID(uint64) ([]apfs.XattrFile, error)
	ReadDirID(uint64) ([]apfs.Entry, error)
	Lookup(string) (apfs.Entry, error)
	Readlink(uint64) (string, error)
	OpenFileID(uint64) (*apfs.File, error)
}
type attributeReceipt struct {
	Name                  string
	NameBytes             []byte
	Flags                 uint16
	Bytes                 int64
	SHA256, ArchiveMember string
}
type inodeReceipt struct {
	Metadata                apfs.InodeMetadata
	Attributes              []attributeReceipt
	LogicalArchiveOmissions []string
}
type entryReceipt struct {
	Path                               string
	ID                                 uint64
	Type                               string
	Bytes                              int64
	SHA256, LinkTarget, HardlinkTarget string
	InodeMetadataMember                string
}
type archiveSummary struct {
	Entries, UniqueInodes, Directories, RegularFiles, Symlinks, Hardlinks, SpecialFiles uint64
	LogicalBytes, OriginalXattrBytes                                                    int64
	CompleteTree                                                                        bool
}
type archiveWriter struct {
	fs              archiveFS
	root, metadata  *tar.Writer
	entries         *json.Encoder
	seenPaths       map[string]uint64
	firstLink       map[uint64]string
	metadataMembers map[uint64]string
	ancestors       map[uint64]bool
	buffer          []byte
	summary         archiveSummary
}

func nanosecondTime(value uint64) time.Time {
	return time.Unix(int64(value/1_000_000_000), int64(value%1_000_000_000))
}
func copyHashed(dst io.Writer, src io.ReaderAt, size int64, buffer []byte) (string, error) {
	if size < 0 {
		return "", fmt.Errorf("negative stream length")
	}
	h := sha256.New()
	n, err := io.CopyBuffer(io.MultiWriter(dst, h), io.NewSectionReader(src, 0, size), buffer)
	if err == nil && n != size {
		err = io.ErrUnexpectedEOF
	}
	return hex.EncodeToString(h.Sum(nil)), err
}
func (w *archiveWriter) preserveMetadata(m apfs.InodeMetadata) (string, map[string]string, error) {
	if name, ok := w.metadataMembers[m.ID]; ok {
		return name, nil, nil
	}
	xattrs, err := w.fs.XattrsID(m.ID)
	if err != nil {
		return "", nil, err
	}
	compressed := false
	for _, x := range xattrs {
		if x.Name == "com.apple.decmpfs" {
			compressed = true
		}
	}
	if m.BSDFlags&0x40000000 != 0 {
		return "", nil, fmt.Errorf("dataless inode requires an actual data source: %d", m.ID)
	}
	if m.BSDFlags&0x20 != 0 && !compressed {
		return "", nil, fmt.Errorf("compressed inode lacks its compression attribute: %d", m.ID)
	}
	// The pinned APFS writer accepts numeric SCHILY.fflags. This preserves
	// every other flag bit without relying on an incomplete name mapping.
	pax := map[string]string{"SCHILY.fflags": fmt.Sprintf("0x%08x", m.BSDFlags&^uint32(0x20)), "LIBARCHIVE.creationtime": fmt.Sprintf("%d.%09d", m.CreateTime/1_000_000_000, m.CreateTime%1_000_000_000)}
	paxBytes := 0
	record := inodeReceipt{Metadata: m}
	for i, x := range xattrs {
		member := fmt.Sprintf("inode/%d/xattr/%d", m.ID, i)
		if err = w.metadata.WriteHeader(&tar.Header{Name: member, Mode: 0600, Size: x.Size, Typeflag: tar.TypeReg, Format: tar.FormatPAX}); err != nil {
			return "", nil, err
		}
		omit := x.Name == "com.apple.decmpfs" || x.Name == "com.apple.fs.symlink" || (compressed && x.Name == "com.apple.ResourceFork")
		var value bytes.Buffer
		var dst io.Writer = w.metadata
		if !omit {
			if x.Size < 0 || x.Size > 8<<20 || int64(paxBytes)+((x.Size+2)/3)*4 > 15<<20 {
				return "", nil, fmt.Errorf("xattrs exceed the pinned writer's PAX limit at inode %d", m.ID)
			}
			dst = io.MultiWriter(w.metadata, &value)
		} else {
			record.LogicalArchiveOmissions = append(record.LogicalArchiveOmissions, x.Name)
		}
		h, e := copyHashed(dst, x, x.Size, w.buffer)
		if e != nil {
			return "", nil, e
		}
		if !omit {
			var escaped strings.Builder
			for _, b := range []byte(x.Name) {
				if b > 32 && b < 127 && b != '%' && b != '=' {
					escaped.WriteByte(b)
				} else {
					fmt.Fprintf(&escaped, "%%%02X", b)
				}
			}
			if escaped.Len() >= 256 {
				return "", nil, fmt.Errorf("xattr name exceeds the pinned writer's decoded-name buffer")
			}
			key := "LIBARCHIVE.xattr." + escaped.String()
			encoded := base64.StdEncoding.EncodeToString(value.Bytes())
			pax[key] = encoded
			paxBytes += len(key) + len(encoded) + 32
		}
		record.Attributes = append(record.Attributes, attributeReceipt{Name: x.Name, NameBytes: []byte(x.Name), Flags: x.Flags, Bytes: x.Size, SHA256: h, ArchiveMember: member})
		w.summary.OriginalXattrBytes += x.Size
	}
	member := fmt.Sprintf("inode/%d/metadata.json", m.ID)
	b, err := json.Marshal(record)
	if err != nil {
		return "", nil, err
	}
	b = append(b, '\n')
	if err = w.metadata.WriteHeader(&tar.Header{Name: member, Mode: 0600, Size: int64(len(b)), Typeflag: tar.TypeReg, Format: tar.FormatPAX}); err != nil {
		return "", nil, err
	}
	if _, err = w.metadata.Write(b); err != nil {
		return "", nil, err
	}
	w.metadataMembers[m.ID] = member
	w.summary.UniqueInodes++
	return member, pax, nil
}

func (w *archiveWriter) emit(id uint64, name string, dtype uint16) (bool, error) {
	if old, ok := w.seenPaths[name]; ok {
		if old != id {
			return false, fmt.Errorf("path changed inode: %s", name)
		}
		return false, nil
	}
	if !utf8.ValidString(name) || (name != "." && (path.Clean(name) != name || strings.HasPrefix(name, "/") || strings.HasPrefix(name, "../"))) {
		return false, fmt.Errorf("unrepresentable archive path")
	}
	m, err := w.fs.StatID(id)
	if err != nil {
		return false, fmt.Errorf("stat %s: %w", name, err)
	}
	if (m.RawMode&0170000)>>12 != dtype {
		return false, fmt.Errorf("directory type differs from inode: %s", name)
	}
	meta, pax, err := w.preserveMetadata(m)
	if err != nil {
		return false, err
	}
	h := &tar.Header{Name: name, Mode: int64(m.RawMode & 07777), Uid: int(m.UID), Gid: int(m.GID), ModTime: nanosecondTime(m.ModTime), AccessTime: nanosecondTime(m.AccessTime), ChangeTime: nanosecondTime(m.ChangeTime), Format: tar.FormatPAX, PAXRecords: pax}
	e := entryReceipt{Path: name, ID: id, InodeMetadataMember: meta}
	var file *apfs.File
	if first, ok := w.firstLink[id]; ok && m.RawMode&0170000 != 0040000 {
		h.Typeflag = tar.TypeLink
		h.Linkname = first
		e.Type = "hardlink"
		e.HardlinkTarget = first
		w.summary.Hardlinks++
	} else {
		switch m.RawMode & 0170000 {
		case 0040000:
			h.Typeflag = tar.TypeDir
			e.Type = "directory"
			w.summary.Directories++
		case 0100000:
			file, err = w.fs.OpenFileID(id)
			if err != nil {
				return false, fmt.Errorf("open %s: %w", name, err)
			}
			h.Typeflag = tar.TypeReg
			h.Size = file.Size
			e.Type = "regular"
			e.Bytes = file.Size
			w.summary.RegularFiles++
			w.summary.LogicalBytes += file.Size
		case 0120000:
			target, e2 := w.fs.Readlink(id)
			if e2 != nil {
				return false, e2
			}
			if target == "" || strings.ContainsRune(target, 0) || !utf8.ValidString(target) {
				return false, fmt.Errorf("unrepresentable symlink target: %s", name)
			}
			h.Typeflag = tar.TypeSymlink
			h.Linkname = target
			e.Type = "symlink"
			e.LinkTarget = target
			w.summary.Symlinks++
		case 0010000:
			h.Typeflag = tar.TypeFifo
			e.Type = "fifo"
			w.summary.SpecialFiles++
		case 0020000, 0060000:
			if m.Rdev == nil {
				return false, fmt.Errorf("device inode lacks rdev: %s", name)
			}
			// Darwin dev_t carries an 8-bit major and a 24-bit minor. The original
			// 32-bit rdev is also retained unchanged in the metadata archive.
			h.Devmajor = int64(*m.Rdev >> 24)
			h.Devminor = int64(*m.Rdev & 0xffffff)
			if m.RawMode&0170000 == 0020000 {
				h.Typeflag = tar.TypeChar
				e.Type = "character-device"
			} else {
				h.Typeflag = tar.TypeBlock
				e.Type = "block-device"
			}
			w.summary.SpecialFiles++
		default:
			return false, fmt.Errorf("unsupported persistent inode type %#o at %s", m.RawMode&0170000, name)
		}
	}
	if err = w.root.WriteHeader(h); err != nil {
		return false, err
	}
	if file != nil {
		e.SHA256, err = copyHashed(w.root, file, file.Size, w.buffer)
		if err != nil {
			return false, err
		}
	}
	if err = w.entries.Encode(e); err != nil {
		return false, err
	}
	if m.RawMode&0170000 != 0040000 {
		if _, ok := w.firstLink[id]; !ok {
			w.firstLink[id] = name
		}
	}
	w.seenPaths[name] = id
	w.summary.Entries++
	return true, nil
}

func (w *archiveWriter) walk(id uint64, name string, depth int) error {
	if depth > 512 || w.ancestors[id] {
		return fmt.Errorf("directory cycle or depth limit")
	}
	w.ancestors[id] = true
	defer delete(w.ancestors, id)
	_, err := w.emit(id, name, uint16(types.DT_DIR))
	if err != nil {
		return err
	}
	entries, err := w.fs.ReadDirID(id)
	if err != nil {
		return err
	}
	for _, e := range entries {
		child := path.Join(name, e.Name)
		if e.Type == uint16(types.DT_DIR) {
			err = w.walk(e.ID, child, depth+1)
		} else {
			_, err = w.emit(e.ID, child, e.Type)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// writeArchive never follows a symlink or creates a host filesystem object from
// an input path. Original xattrs/flags are kept separately from decompressed
// file bytes; a restorer must not apply decmpfs/UF_COMPRESSED to those bytes.
func writeArchive(fs archiveFS, rootOut, metadataOut, entryOut io.Writer, selected []string) (archiveSummary, error) {
	w := &archiveWriter{fs: fs, root: tar.NewWriter(rootOut), metadata: tar.NewWriter(metadataOut), entries: json.NewEncoder(entryOut), seenPaths: map[string]uint64{}, firstLink: map[uint64]string{}, metadataMembers: map[uint64]string{}, ancestors: map[uint64]bool{}, buffer: make([]byte, 1<<20)}
	var err error
	if len(selected) == 0 {
		err = w.walk(types.ROOT_DIR_INO_NUM, ".", 0)
		w.summary.CompleteTree = err == nil
	} else {
		slices.Sort(selected)
		for _, name := range selected {
			name, err = cleanSelectedPath(name)
			if err != nil {
				break
			}
			parts := strings.Split(name, "/")
			ancestors := []string{"."}
			for i := 1; i < len(parts); i++ {
				ancestors = append(ancestors, strings.Join(parts[:i], "/"))
			}
			for _, a := range ancestors {
				e, e2 := fs.Lookup(a)
				if a == "." {
					e, e2 = fs.Lookup("/")
				}
				if e2 != nil {
					err = e2
					break
				}
				if e.Type != uint16(types.DT_DIR) {
					err = fmt.Errorf("selected path crosses a non-directory")
					break
				}
				_, err = w.emit(e.ID, a, e.Type)
				if err != nil {
					break
				}
			}
			if err != nil {
				break
			}
			e, e2 := fs.Lookup(name)
			if e2 != nil {
				err = e2
				break
			}
			if e.Type == uint16(types.DT_DIR) {
				err = w.walk(e.ID, name, len(parts))
			} else {
				_, err = w.emit(e.ID, name, e.Type)
			}
			if err != nil {
				break
			}
		}
	}
	if err != nil {
		return w.summary, err
	}
	if err = w.root.Close(); err != nil {
		return w.summary, err
	}
	if err = w.metadata.Close(); err != nil {
		return w.summary, err
	}
	return w.summary, nil
}
