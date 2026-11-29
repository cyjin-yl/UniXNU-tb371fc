// SPDX-License-Identifier: MIT
package apfs

import (
	"bytes"
	"io"
	"io/fs"
	"testing"

	"github.com/blacktop/go-apfs/types"
)

func TestRouteAMetadataFixedFieldsAndOriginalBytes(t *testing.T) {
	b := make([]byte, 92)
	for i := 0; i < 7; i++ {
		le.PutUint64(b[i*8:], uint64(i+10))
	}
	for i := 0; i < 6; i++ {
		le.PutUint32(b[56+i*4:], uint32(i+100))
	}
	le.PutUint16(b[80:], uint16(types.REG)|07751)
	le.PutUint64(b[84:], 12345)
	m, err := decodeInodeMetadata(42, b)
	if err != nil {
		t.Fatal(err)
	}
	if m.ID != 42 || m.ParentID != 10 || m.PrivateID != 11 || m.CreateTime != 12 || m.ModTime != 13 || m.ChangeTime != 14 || m.AccessTime != 15 || m.InternalFlags != 16 || m.NchildrenOrNlink != 100 || m.ProtectionClass != 101 || m.WriteGeneration != 102 || m.BSDFlags != 103 || m.UID != 104 || m.GID != 105 || m.LogicalSize != 12345 {
		t.Fatalf("lost inode fields: %+v", m)
	}
	if m.Mode.Perm() != 0751 || m.Mode&(fs.ModeSetuid|fs.ModeSetgid|fs.ModeSticky) != (fs.ModeSetuid|fs.ModeSetgid|fs.ModeSticky) {
		t.Fatalf("lost mode: %v", m.Mode)
	}
	if !bytes.Equal(m.RawInode, b) {
		t.Fatal("raw metadata differs")
	}
	b[0] ^= 0xff
	if bytes.Equal(m.RawInode, b) {
		t.Fatal("raw metadata aliases input")
	}
}

func TestRouteAMetadataRdevAndBounds(t *testing.T) {
	b := make([]byte, 108)
	le.PutUint16(b[80:], uint16(types.CHR)|0600)
	le.PutUint16(b[92:], 1)
	le.PutUint16(b[94:], 8)
	b[96] = byte(types.INO_EXT_TYPE_RDEV)
	le.PutUint16(b[98:], 4)
	le.PutUint32(b[100:], 0x01000002)
	m, err := decodeInodeMetadata(1, b)
	if err != nil || m.Rdev == nil || *m.Rdev != 0x01000002 {
		t.Fatal(m, err)
	}
	for _, n := range []int{0, 91, 93, 95, 99, 102} {
		if _, err := decodeInodeMetadata(1, b[:n]); err == nil {
			t.Fatalf("accepted truncated inode: %d", n)
		}
	}
	le.PutUint16(b[98:], 3)
	if _, err := decodeInodeMetadata(1, b); err == nil {
		t.Fatal("accepted malformed rdev")
	}
}

func TestRouteAMetadataUsesActualReaderAndXattrStreams(t *testing.T) {
	image := rangedFixture()
	r := openTestReader(t, image)
	m, err := r.StatID(3)
	if err != nil || m.RawMode != uint16(types.REG)|0755 || m.LogicalSize != 7 {
		t.Fatal(m, err)
	}
	if _, err := r.StatID(999); err == nil {
		t.Fatal("missing inode became metadata")
	}
	for _, tc := range []struct {
		id   uint64
		name string
		want []byte
	}{
		{3, types.XATTR_RESOURCEFORK_EA_NAME, []byte("fork")},
		{4, types.XATTR_SYMLINK_EA_NAME, []byte("fixture.loctable\x00")},
	} {
		x, err := r.XattrsID(tc.id)
		if err != nil || len(x) != 1 || x[0].Name != tc.name {
			t.Fatal(x, err)
		}
		got, err := io.ReadAll(io.NewSectionReader(x[0], 0, x[0].Size))
		if err != nil || !bytes.Equal(got, tc.want) {
			t.Fatal(got, err)
		}
	}
	x, err := r.XattrsID(5)
	if err != nil || len(x) != 1 || x[0].Flags&xattrStream == 0 {
		t.Fatal(x, err)
	}
	b, err := io.ReadAll(io.NewSectionReader(x[0], 0, x[0].Size))
	if err != nil || le.Uint32(b) != decmpfsMagic || string(b[17:]) != "hello" {
		t.Fatal(b, err)
	}
	if r.ContainerSize() != int64(len(image)) || !r.SealedVolume() {
		t.Fatal("lost container geometry")
	}
}

func TestRouteAMetadataDirectoryNameFormats(t *testing.T) {
	for _, hashed := range []bool{false, true} {
		offset := 10
		if hashed {
			offset = 12
		}
		key := make([]byte, offset+6)
		copy(key[offset:], "alpha\x00")
		if hashed {
			le.PutUint32(key[8:], 0xa5421000|6)
		} else {
			le.PutUint16(key[8:], 6)
		}
		rec := record{key: key, value: make([]byte, 18)}
		name, err := directoryRecordName(rec, hashed)
		if err != nil || string(name) != "alpha" {
			t.Fatal(hashed, string(name), err)
		}
		for _, n := range []int{0, offset - 1, offset + 5} {
			bad := rec
			bad.key = key[:n]
			if _, err = directoryRecordName(bad, hashed); err == nil {
				t.Fatal("accepted truncated name", hashed, n)
			}
		}
		bad := rec
		bad.value = bad.value[:17]
		if _, err = directoryRecordName(bad, hashed); err == nil {
			t.Fatal("accepted short directory value")
		}
		copy(key[offset:], "../xx\x00")
		if _, err = directoryRecordName(rec, hashed); err == nil {
			t.Fatal("accepted unsafe name")
		}
	}
}
