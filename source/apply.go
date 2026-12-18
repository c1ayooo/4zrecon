package source

// 模板包落地：解包校验（自 4zrcin internal/rulesource/apply.go 的
// unpackTarball 语义移植：拒绝越界/反斜杠/隐藏段、限条目与字节）+ 整树镜像
// 的清单与差异计算。
//
// 与 4zrcin 的差异：4zrcin 把远端规则合并进实例规则库（operator 手写文件
// 有所有权保护）；4zrecon-template 是唯一事实源，本地 tree/ 是纯镜像，
// 因此没有归属合并——差异只用于结果计数（新增/更新/删除）。

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
)

const (
	maxArchiveEntries = 40000
	maxUnpackedBytes  = 512 << 20
)

// ExtractTarball 把 tar.gz 解到 dest。拒绝符号链接等非常规条目、绝对路径、
// `..` 与反斜杠；GitHub tarball 首段 <owner>-<repo>-<sha>/ 剥掉。
func ExtractTarball(archive []byte, dest string) error {
	if len(archive) < 2 || archive[0] != 0x1f || archive[1] != 0x8b {
		return fmt.Errorf("模板包不是合法的 tar.gz")
	}
	gz, err := gzip.NewReader(bytes.NewReader(archive))
	if err != nil {
		return fmt.Errorf("模板包不是合法的 tar.gz：%v", err)
	}
	defer gz.Close()
	reader := tar.NewReader(io.LimitReader(gz, maxUnpackedBytes+1))
	entries, total := 0, int64(0)
	for {
		header, err := reader.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return fmt.Errorf("模板包不是合法的 tar.gz：%v", err)
		}
		switch header.Typeflag {
		case tar.TypeReg:
		case tar.TypeDir, tar.TypeXHeader, tar.TypeXGlobalHeader, tar.TypeGNULongName, tar.TypeGNULongLink:
			// 目录与 tar 元数据头（GitHub tarball 常见 pax_global_header）跳过。
			continue
		default:
			// 符号链接/硬链接等不收：避免路径逃逸与供应链注入。
			return fmt.Errorf("拒绝非常规条目 typeflag=%d name=%q", header.Typeflag, header.Name)
		}
		raw := strings.TrimPrefix(header.Name, "./")
		for _, segment := range strings.Split(raw, "/") {
			if segment == ".." || strings.Contains(segment, "\\") {
				return fmt.Errorf("模板包内有非法路径：%q", header.Name)
			}
		}
		clean := path.Clean(raw)
		if clean == "." || path.IsAbs(clean) {
			continue
		}
		parts := strings.SplitN(clean, "/", 2)
		if len(parts) != 2 {
			continue // 首段（GitHub 的 owner-repo-sha）自身不是内容
		}
		rel := parts[1]
		if hasHiddenSegment(rel) {
			continue
		}
		if entries >= maxArchiveEntries {
			return fmt.Errorf("模板包条目超过 %d 个", maxArchiveEntries)
		}
		entries++
		total += header.Size
		if total > maxUnpackedBytes {
			return fmt.Errorf("模板包解压后超过 %d MiB 上限", maxUnpackedBytes>>20)
		}
		dst := filepath.Join(dest, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			return err
		}
		f, err := os.OpenFile(dst, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o644)
		if err != nil {
			return err
		}
		if _, err := io.Copy(f, reader); err != nil {
			f.Close()
			return err
		}
		if err := f.Close(); err != nil {
			return err
		}
	}
	return gz.Close()
}

func hasHiddenSegment(name string) bool {
	for _, segment := range strings.Split(name, "/") {
		if strings.HasPrefix(segment, ".") {
			return true
		}
	}
	return false
}

// FileRecord 是归属清单里的一条文件（path + sha256）。
type FileRecord struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
}

// manifest 计算目录清单（排序）与整体 revision（路径+内容的聚合 sha256）。
func manifest(dir string) ([]FileRecord, string, error) {
	var files []FileRecord
	hash := sha256.New()
	err := filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(dir, p)
		if err != nil {
			return err
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		sum := sha256.Sum256(data)
		rec := FileRecord{Path: filepath.ToSlash(rel), SHA256: hex.EncodeToString(sum[:])}
		files = append(files, rec)
		io.WriteString(hash, rec.Path+"\x00"+rec.SHA256+"\n")
		return nil
	})
	if err != nil {
		return nil, "", err
	}
	sort.Slice(files, func(i, j int) bool { return files[i].Path < files[j].Path })
	return files, hex.EncodeToString(hash.Sum(nil)), nil
}

// diffManifest 对比新旧清单，返回 (新增, 更新, 删除) 计数——只用于结果展示。
func diffManifest(old, new []FileRecord) (added, updated, deleted int) {
	prev := map[string]string{}
	for _, f := range old {
		prev[f.Path] = f.SHA256
	}
	next := map[string]string{}
	for _, f := range new {
		next[f.Path] = f.SHA256
		if oldSHA, ok := prev[f.Path]; !ok {
			added++
		} else if oldSHA != f.SHA256 {
			updated++
		}
	}
	for p := range prev {
		if _, ok := next[p]; !ok {
			deleted++
		}
	}
	return added, updated, deleted
}
