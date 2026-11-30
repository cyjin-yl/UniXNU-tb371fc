// SPDX-License-Identifier: MIT
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

type listFlag []string

func (v *listFlag) String() string     { return strings.Join(*v, ",") }
func (v *listFlag) Set(s string) error { *v = append(*v, s); return nil }

type outputBudget struct{ remaining int64 }
type boundedWriter struct {
	io.Writer
	budget *outputBudget
}

func (w boundedWriter) Write(p []byte) (int, error) {
	if int64(len(p)) > w.budget.remaining {
		return 0, fmt.Errorf("output byte budget exceeded")
	}
	n, err := w.Writer.Write(p)
	w.budget.remaining -= int64(n)
	return n, err
}

type outputReceipt struct {
	Name   string
	Bytes  int64
	SHA256 string
}

func fileReceipt(p string) (outputReceipt, error) {
	f, err := os.Open(p)
	if err != nil {
		return outputReceipt{}, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	return outputReceipt{filepath.Base(p), n, hex.EncodeToString(h.Sum(nil))}, err
}

func run() (result map[string]any, err error) {
	var spec inputSpec
	var mode, out string
	var maxOutput int64
	var selected listFlag
	flag.StringVar(&spec.URL, "url", "", "Pinned official HTTPS IPSW URL")
	flag.StringVar(&spec.Member, "member", "", "Exact stored ZIP member path")
	flag.Int64Var(&spec.ArchiveSize, "archive-size", 0, "Expected outer IPSW byte size")
	flag.StringVar(&spec.Local, "local", "", "Existing local APFS/UDIF/AEA image, read only")
	flag.StringVar(&spec.PEMDB, "pem-db", "", "Existing public AEA key database, if required")
	flag.Int64Var(&spec.ReadBudget, "max-read-bytes", 256<<20, "Bound on total source ReaderAt requests")
	flag.StringVar(&mode, "mode", "inspect", "inspect, raw-apfs, or archive")
	flag.StringVar(&out, "output", "", "Fresh output directory for export")
	flag.Int64Var(&maxOutput, "max-output-bytes", 0, "Explicit total output byte limit")
	flag.Var(&selected, "path", "Exact physical path to export; repeatable. Omit for whole tree.")
	flag.Parse()
	result = map[string]any{"schema": "route-a-rootfs-export-v1", "complete": false, "mode": mode, "guest_executed": false, "global_volume_seal_verified": false}
	start := time.Now()
	var s *inputSource
	var outputDir string
	defer func() {
		result["elapsed_seconds"] = time.Since(start).Seconds()
		if s != nil {
			result["source_requested_bytes"] = s.Meter.requested
			if s.Remote != nil {
				requests, bytes := s.Remote.Stats()
				result["http_range_requests"] = requests
				result["http_range_bytes"] = bytes
			}
		}
		if err != nil {
			result["error"] = err.Error()
		}
		if outputDir != "" {
			raw, e2 := json.MarshalIndent(result, "", "  ")
			if e2 == nil {
				e2 = os.WriteFile(filepath.Join(outputDir, "result.json"), append(raw, '\n'), 0600)
			}
			if e2 != nil && err == nil {
				err = e2
				result["complete"] = false
				result["error"] = err.Error()
			}
		}
	}()
	if flag.NArg() != 0 || (mode != "inspect" && mode != "raw-apfs" && mode != "archive") {
		return result, fmt.Errorf("invalid arguments")
	}
	if mode != "archive" && len(selected) != 0 {
		return result, fmt.Errorf("path selection is only valid for archive mode")
	}
	if mode == "inspect" {
		if out != "" || maxOutput != 0 {
			return result, fmt.Errorf("inspect does not write output")
		}
	} else if out == "" || maxOutput <= 0 {
		return result, fmt.Errorf("export requires fresh output and positive byte budget")
	}
	for _, p := range selected {
		if _, e := cleanSelectedPath(p); e != nil {
			return result, e
		}
	}
	var e error
	s, e = openInput(spec)
	if e != nil {
		return result, e
	}
	defer s.Close()
	result["input"] = s.Info
	if mode == "inspect" {
		result["complete"] = true
		return result, nil
	}
	// Resolve the parent before creating anything. Export is confined to a new
	// directory, and input paths are never used as host output paths.
	abs, e := filepath.Abs(out)
	if e != nil {
		return result, e
	}
	parent, e := filepath.EvalSymlinks(filepath.Dir(abs))
	if e != nil {
		return result, e
	}
	abs = filepath.Join(parent, filepath.Base(abs))
	if _, e = os.Lstat(abs); !os.IsNotExist(e) {
		return result, fmt.Errorf("output already exists or cannot be checked")
	}
	if spec.Local != "" {
		input, e2 := filepath.EvalSymlinks(spec.Local)
		if e2 != nil {
			return result, e2
		}
		input, e2 = filepath.Abs(input)
		if e2 != nil {
			return result, e2
		}
		if abs == input || strings.HasPrefix(abs, filepath.Dir(input)+string(os.PathSeparator)) {
			return result, fmt.Errorf("output must be outside the local input directory")
		}
	}
	var capacity syscall.Statfs_t
	if e = syscall.Statfs(parent, &capacity); e != nil {
		return result, e
	}
	available := uint64(capacity.Bavail) * uint64(capacity.Bsize)
	result["capacity"] = map[string]any{"available_bytes": available, "output_budget_bytes": maxOutput, "apfs_container_bytes": s.Info.APFSBytes}
	if uint64(maxOutput) > available || available-uint64(maxOutput) < 64<<20 {
		return result, fmt.Errorf("insufficient output capacity")
	}
	if mode == "raw-apfs" && maxOutput < s.Info.APFSBytes {
		return result, fmt.Errorf("raw container exceeds output budget")
	}
	if e = os.Mkdir(abs, 0700); e != nil {
		return result, e
	}
	outputDir = abs
	result["output"] = abs
	budget := &outputBudget{remaining: maxOutput}
	var names []string
	if mode == "raw-apfs" {
		names = []string{"root.apfs"}
	} else {
		names = []string{"root.tar", "metadata.tar", "entries.jsonl"}
	}
	files := make([]*os.File, 0, len(names))
	defer func() {
		for _, f := range files {
			_ = f.Close()
		}
	}()
	writers := make([]io.Writer, 0, len(names))
	for _, name := range names {
		f, e2 := os.OpenFile(filepath.Join(abs, name+".partial"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if e2 != nil {
			return result, e2
		}
		files = append(files, f)
		writers = append(writers, boundedWriter{f, budget})
	}
	if mode == "raw-apfs" {
		h, e2 := copyHashed(writers[0], s.Raw, s.Info.APFSBytes, make([]byte, 4<<20))
		if e2 != nil {
			return result, e2
		}
		result["raw_apfs_sha256"] = h
	} else {
		summary, e2 := writeArchive(s.FS, writers[0], writers[1], writers[2], selected)
		result["archive"] = summary
		result["selected_paths"] = selected
		result["compression_contract"] = "root.tar contains logical decompressed regular files; metadata.tar retains every original xattr, raw inode, BSD flag and protection class. A restorer must normalize compression metadata when installing logical bytes, or restore the exact raw APFS stream."
		if e2 != nil {
			return result, e2
		}
	}
	var outputs []outputReceipt
	for i, f := range files {
		if e = f.Sync(); e != nil {
			return result, e
		}
		if e = f.Close(); e != nil {
			return result, e
		}
		p := filepath.Join(abs, names[i]+".partial")
		rec, e2 := fileReceipt(p)
		if e2 != nil {
			return result, e2
		}
		rec.Name = names[i]
		if e = os.Rename(p, filepath.Join(abs, names[i])); e != nil {
			return result, e
		}
		outputs = append(outputs, rec)
	}
	result["artifacts"] = outputs
	result["complete"] = true
	return result, nil
}
func main() {
	result, err := run()
	if e := json.NewEncoder(os.Stdout).Encode(result); e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
