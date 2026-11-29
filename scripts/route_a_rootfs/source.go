// SPDX-License-Identifier: MIT
// Uses the pinned ipsw ranged reader and AEA implementation. Their HTTPS,
// immutable-range, chunk-authentication and APFS validation gates stay intact.
package main

import (
	"archive/zip"
	"fmt"
	"io"
	"net/url"
	"os"
	"strings"

	apfs "github.com/blacktop/go-apfs"
	"github.com/blacktop/go-apfs/pkg/disk/dmg"
	"github.com/blacktop/ipsw/internal/download"
	"github.com/blacktop/ipsw/pkg/aea"
)

type inputSpec struct {
	URL, Member, Local, PEMDB string
	ArchiveSize, ReadBudget   int64
}
type inputInfo struct {
	URL, Member, Local                                                    string
	ArchiveBytes, MemberOffset, MemberBytes, DecodedImageBytes, APFSBytes int64
	MemberCRC32                                                           uint32
	AEA, UDIF, SealedVolume                                               bool
	WholeMemberDigestVerified, VolumeSealVerified                         bool
}
type inputSource struct {
	FS     *apfs.Reader
	Raw    io.ReaderAt
	Info   inputInfo
	Remote *download.RangeReader
	Local  *os.File
	Meter  *meteredReader
}
type meteredReader struct {
	io.ReaderAt
	limit, requested int64
}

func (m *meteredReader) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 || int64(len(p)) > m.limit-m.requested {
		return 0, fmt.Errorf("input read budget exceeded")
	}
	m.requested += int64(len(p))
	return m.ReaderAt.ReadAt(p, off)
}
func (s *inputSource) Close() error {
	if s.Local != nil {
		return s.Local.Close()
	}
	return nil
}

func openInput(spec inputSpec) (_ *inputSource, err error) {
	if spec.ReadBudget <= 0 || (spec.URL == "") == (spec.Local == "") {
		return nil, fmt.Errorf("choose exactly one input and a positive read budget")
	}
	s := &inputSource{}
	defer func() {
		if err != nil {
			_ = s.Close()
		}
	}()
	var source io.ReaderAt
	var size int64
	if spec.URL != "" {
		u, e := url.Parse(spec.URL)
		if e != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || spec.Member == "" || spec.ArchiveSize <= 0 {
			return nil, fmt.Errorf("HTTPS URL, exact member and archive size are required")
		}
		s.Remote, err = download.NewRangeReader(spec.URL, &download.RemoteConfig{Insecure: false})
		if err != nil {
			return nil, err
		}
		if s.Remote.Size() != spec.ArchiveSize {
			return nil, fmt.Errorf("archive size differs: %d", s.Remote.Size())
		}
		s.Meter = &meteredReader{ReaderAt: s.Remote, limit: spec.ReadBudget}
		zr, e := zip.NewReader(s.Meter, s.Remote.Size())
		if e != nil {
			return nil, e
		}
		var selected *zip.File
		for _, f := range zr.File {
			if f.Name == spec.Member {
				if selected != nil {
					return nil, fmt.Errorf("duplicate ZIP member")
				}
				selected = f
			}
		}
		if selected == nil || selected.Method != zip.Store || selected.CompressedSize64 != selected.UncompressedSize64 {
			return nil, fmt.Errorf("member is missing or not stored")
		}
		off, e := selected.DataOffset()
		if e != nil {
			return nil, e
		}
		if off < 0 || off > s.Remote.Size() || selected.UncompressedSize64 > uint64(s.Remote.Size()-off) {
			return nil, fmt.Errorf("member leaves archive")
		}
		size = int64(selected.UncompressedSize64)
		source = io.NewSectionReader(s.Meter, off, size)
		s.Info = inputInfo{URL: spec.URL, Member: spec.Member, ArchiveBytes: s.Remote.Size(), MemberOffset: off, MemberBytes: size, MemberCRC32: selected.CRC32}
	} else {
		if spec.Member != "" || spec.ArchiveSize != 0 {
			return nil, fmt.Errorf("ZIP options cannot accompany a local image")
		}
		s.Local, err = os.Open(spec.Local)
		if err != nil {
			return nil, err
		}
		st, e := s.Local.Stat()
		if e != nil {
			return nil, e
		}
		if !st.Mode().IsRegular() {
			return nil, fmt.Errorf("local image is not a regular file")
		}
		size = st.Size()
		s.Meter = &meteredReader{ReaderAt: s.Local, limit: spec.ReadBudget}
		source = s.Meter
		s.Info = inputInfo{Local: spec.Local, MemberBytes: size}
	}
	magic := make([]byte, 4)
	if _, err = source.ReadAt(magic, 0); err != nil {
		return nil, err
	}
	if string(magic) == aea.Magic {
		metadata, e := aea.ReadMetadata(source, size)
		if e != nil {
			return nil, e
		}
		key, e := metadata.SymmetricKey(nil, spec.PEMDB, "", false)
		if e != nil {
			return nil, fmt.Errorf("resolve public AEA key: %w", e)
		}
		r, e := aea.NewReader(source, size, key)
		if e != nil {
			return nil, e
		}
		source = r
		size = r.Size()
		s.Info.AEA = true
	}
	if size >= 512 {
		if _, err = source.ReadAt(magic, size-512); err != nil {
			return nil, err
		}
		if string(magic) == "koly" {
			r, e := dmg.NewDMG(io.NewSectionReader(source, 0, size))
			if e != nil {
				return nil, e
			}
			if e = r.Load(); e != nil {
				return nil, e
			}
			source = r
			size = int64(r.GetSize())
			s.Info.UDIF = true
		}
	}
	s.Info.DecodedImageBytes = size
	s.FS, err = apfs.OpenReader(source, size)
	if err != nil {
		return nil, fmt.Errorf("APFS input: %w", err)
	}
	s.Raw = source
	s.Info.APFSBytes = s.FS.ContainerSize()
	s.Info.SealedVolume = s.FS.SealedVolume()
	return s, nil
}

func cleanSelectedPath(p string) (string, error) {
	if p == "/" {
		return ".", nil
	}
	p = strings.TrimPrefix(p, "/")
	if p == "" || strings.HasSuffix(p, "/") || strings.ContainsRune(p, 0) {
		return "", fmt.Errorf("invalid selected path")
	}
	for _, s := range strings.Split(p, "/") {
		if s == "" || s == "." || s == ".." {
			return "", fmt.Errorf("noncanonical selected path")
		}
	}
	return p, nil
}
