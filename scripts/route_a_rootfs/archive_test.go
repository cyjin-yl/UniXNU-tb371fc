// SPDX-License-Identifier: MIT
package main

import (
	"archive/tar"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"testing"

	apfs "github.com/blacktop/go-apfs"
)

type fixtureFS struct {
	data    map[uint64]apfs.InodeMetadata
	missing bool
}

func (f fixtureFS) StatID(id uint64) (apfs.InodeMetadata, error) {
	m, ok := f.data[id]
	if !ok || f.missing {
		return m, fmt.Errorf("missing inode")
	}
	return m, nil
}
func (f fixtureFS) XattrsID(id uint64) ([]apfs.XattrFile, error) {
	if id != 3 {
		return nil, nil
	}
	b := []byte{0, 1, 2, 0xff}
	return []apfs.XattrFile{{Name: "com.apple.test", Flags: 2, File: &apfs.File{ReaderAt: bytes.NewReader(b), Size: int64(len(b))}}}, nil
}
func (f fixtureFS) ReadDirID(id uint64) ([]apfs.Entry, error) {
	if id == 2 {
		return []apfs.Entry{{Name: "a", ID: 3, Type: 8}, {Name: "b", ID: 3, Type: 8}, {Name: "link", ID: 4, Type: 10}, {Name: "empty", ID: 5, Type: 4}}, nil
	}
	return nil, nil
}
func (f fixtureFS) Lookup(p string) (apfs.Entry, error) {
	if p == "/" || p == "." {
		return apfs.Entry{ID: 2, Type: 4}, nil
	}
	for _, e := range mustEntries(f) {
		if e.Name == p {
			return e, nil
		}
	}
	return apfs.Entry{}, fmt.Errorf("missing")
}
func mustEntries(f fixtureFS) []apfs.Entry             { v, _ := f.ReadDirID(2); return v }
func (f fixtureFS) Readlink(id uint64) (string, error) { return "/outside/original-target", nil }
func (f fixtureFS) OpenFileID(id uint64) (*apfs.File, error) {
	b := []byte("content")
	return &apfs.File{ReaderAt: bytes.NewReader(b), Size: int64(len(b))}, nil
}
func sampleFS() fixtureFS {
	return fixtureFS{data: map[uint64]apfs.InodeMetadata{
		2: {ID: 2, RawMode: 0040755, UID: 0, GID: 0, RawInode: []byte{2}},
		3: {ID: 3, RawMode: 0106751, UID: 501, GID: 20, NchildrenOrNlink: 2, BSDFlags: 0x11, RawInode: []byte{3, 0, 0xff}, CreateTime: 12, ModTime: 1_234_567_890, ChangeTime: 2_345_678_901, AccessTime: 3_456_789_012},
		4: {ID: 4, RawMode: 0120777, UID: 502, GID: 21, RawInode: []byte{4}},
		5: {ID: 5, RawMode: 0041770, UID: 503, GID: 22, RawInode: []byte{5}},
	}}
}

func TestArchivePreservesMetadataLinksAndOriginalAttributeBytes(t *testing.T) {
	var root, meta, entries bytes.Buffer
	s, err := writeArchive(sampleFS(), &root, &meta, &entries, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !s.CompleteTree || s.Entries != 5 || s.UniqueInodes != 4 || s.Hardlinks != 1 || s.Symlinks != 1 || s.Directories != 2 || s.LogicalBytes != 7 {
		t.Fatalf("summary %+v", s)
	}
	tr := tar.NewReader(bytes.NewReader(root.Bytes()))
	headers := map[string]*tar.Header{}
	contents := map[string][]byte{}
	for {
		h, e := tr.Next()
		if e == io.EOF {
			break
		}
		if e != nil {
			t.Fatal(e)
		}
		headers[h.Name] = h
		contents[h.Name], e = io.ReadAll(tr)
		if e != nil {
			t.Fatal(e)
		}
	}
	a := headers["a"]
	if a.Uid != 501 || a.Gid != 20 || a.Mode != 06751 || a.ModTime.UnixNano() != 1_234_567_890 || string(contents["a"]) != "content" {
		t.Fatalf("lost fields: %+v", a)
	}
	if a.PAXRecords["LIBARCHIVE.xattr.com.apple.test"] != "AAEC/w==" || a.PAXRecords["SCHILY.fflags"] != "0x00000011" || a.PAXRecords["LIBARCHIVE.creationtime"] != "0.000000012" {
		t.Fatalf("lost importable metadata: %+v", a.PAXRecords)
	}
	if headers["b"].Typeflag != tar.TypeLink || headers["b"].Linkname != "a" || headers["b"].Size != 0 {
		t.Fatal("hardlink duplicated data")
	}
	if headers["link"].Typeflag != tar.TypeSymlink || headers["link"].Linkname != "/outside/original-target" {
		t.Fatal("symlink was followed or rewritten")
	}
	if headers["empty"].Typeflag != tar.TypeDir || headers["empty"].Mode != 01770 {
		t.Fatal("empty directory or sticky bit lost")
	}
	tr = tar.NewReader(bytes.NewReader(meta.Bytes()))
	var inode inodeReceipt
	var attr []byte
	for {
		h, e := tr.Next()
		if e == io.EOF {
			break
		}
		if e != nil {
			t.Fatal(e)
		}
		b, e := io.ReadAll(tr)
		if e != nil {
			t.Fatal(e)
		}
		if h.Name == "inode/3/metadata.json" {
			if e = json.Unmarshal(b, &inode); e != nil {
				t.Fatal(e)
			}
		}
		if h.Name == "inode/3/xattr/0" {
			attr = b
		}
	}
	if !bytes.Equal(attr, []byte{0, 1, 2, 0xff}) || inode.Metadata.BSDFlags != 0x11 || inode.Metadata.CreateTime != 12 || !bytes.Equal(inode.Metadata.RawInode, []byte{3, 0, 0xff}) || len(inode.Attributes) != 1 {
		t.Fatalf("lost original metadata: %+v", inode)
	}
	if len(strings.Split(strings.TrimSpace(entries.String()), "\n")) != 5 {
		t.Fatal("entry manifest differs")
	}
}

func TestArchiveSubsetAndFailuresStayExplicit(t *testing.T) {
	var a, b, c bytes.Buffer
	s, e := writeArchive(sampleFS(), &a, &b, &c, []string{"/a"})
	if e != nil || s.CompleteTree || s.Entries != 2 {
		t.Fatal(s, e)
	}
	f := sampleFS()
	f.missing = true
	if _, e = writeArchive(f, &a, &b, &c, nil); e == nil {
		t.Fatal("missing root silently exported")
	}
	for _, p := range []string{"../a", "a/../b", "/a//b", "/a/", "\x00"} {
		if _, e = cleanSelectedPath(p); e == nil {
			t.Fatalf("accepted bad path %q", p)
		}
	}
	var out bytes.Buffer
	w := boundedWriter{Writer: &out, budget: &outputBudget{remaining: 2}}
	if _, e = w.Write([]byte("abc")); e == nil || out.Len() != 0 {
		t.Fatal("output budget partially wrote an overlarge chunk")
	}
}

type compressedFixture struct{ fixtureFS }

func (f compressedFixture) XattrsID(id uint64) ([]apfs.XattrFile, error) {
	x, e := f.fixtureFS.XattrsID(id)
	if id == 3 {
		for _, name := range []string{"com.apple.decmpfs", "com.apple.ResourceFork"} {
			b := []byte("original compression bytes")
			x = append(x, apfs.XattrFile{Name: name, Flags: 2, File: &apfs.File{ReaderAt: bytes.NewReader(b), Size: int64(len(b))}})
		}
	}
	return x, e
}
func TestLogicalArchiveRetainsRawCompressionButDoesNotReapplyIt(t *testing.T) {
	f := compressedFixture{sampleFS()}
	m := f.data[3]
	m.BSDFlags |= 0x20
	f.data[3] = m
	var root, meta, entries bytes.Buffer
	_, err := writeArchive(f, &root, &meta, &entries, nil)
	if err != nil {
		t.Fatal(err)
	}
	tr := tar.NewReader(bytes.NewReader(root.Bytes()))
	for {
		h, e := tr.Next()
		if e == io.EOF {
			break
		}
		if e != nil {
			t.Fatal(e)
		}
		if h.Name == "a" {
			if h.PAXRecords["SCHILY.fflags"] != "0x00000011" || h.PAXRecords["LIBARCHIVE.xattr.com.apple.decmpfs"] != "" || h.PAXRecords["LIBARCHIVE.xattr.com.apple.ResourceFork"] != "" || h.PAXRecords["LIBARCHIVE.xattr.com.apple.test"] == "" {
				t.Fatal(h.PAXRecords)
			}
		}
	}
	tr = tar.NewReader(bytes.NewReader(meta.Bytes()))
	found := false
	for {
		h, e := tr.Next()
		if e == io.EOF {
			break
		}
		if e != nil {
			t.Fatal(e)
		}
		if h.Name == "inode/3/metadata.json" {
			var r inodeReceipt
			if e = json.NewDecoder(tr).Decode(&r); e != nil {
				t.Fatal(e)
			}
			if len(r.Attributes) != 3 || len(r.LogicalArchiveOmissions) != 2 || r.Metadata.BSDFlags != 0x31 {
				t.Fatal(r)
			}
			found = true
		}
	}
	if !found {
		t.Fatal("original compression metadata missing")
	}
	f.data[3] = apfs.InodeMetadata{ID: 3, RawMode: 0100644, BSDFlags: 0x40000000}
	if _, e := writeArchive(f, &root, &meta, &entries, nil); e == nil {
		t.Fatal("dataless input was silently materialized")
	}
}
