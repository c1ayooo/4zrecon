// Package quarantine keeps third-party GitHub content under its immutable
// SHA-256 name. Nothing in this package executes, renders or interprets the
// stored bytes; it only preserves them and their origin for the audit gate.
package quarantine

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// MaxEntryBytes is the largest single file the quarantine accepts. The GitHub
// client already caps raw reads at 64 KiB; this is the storage-side backstop.
const MaxEntryBytes = 4 << 20

// Meta is the origin of one quarantined file. SHA is filled by Put when empty.
type Meta struct {
	Repo string `json:"repo"`
	Path string `json:"path"`
	Ref  string `json:"ref"`
	SHA  string `json:"sha"`
	URL  string `json:"url"`
}

// Entry is one stored file and the observed time of its write.
type Entry struct {
	SHA       string    `json:"sha"`
	Dir       string    `json:"dir"`
	Size      int64     `json:"size"`
	Meta      Meta      `json:"meta"`
	CreatedAt time.Time `json:"created_at"`
}

// Store is a quarantine rooted at Dir. The zero value is not usable; use New.
type Store struct {
	Dir string
}

// New builds a store rooted at dir.
func New(dir string) *Store { return &Store{Dir: dir} }

type entryFile struct {
	SHA       string    `json:"sha"`
	Dir       string    `json:"dir"`
	Size      int64     `json:"size"`
	Meta      Meta      `json:"meta"`
	CreatedAt time.Time `json:"created_at"`
}

// Put stores content under its SHA-256. A repeated Put of the same bytes and
// metadata returns the existing entry instead of overwriting evidence.
func (s *Store) Put(content []byte, meta Meta) (Entry, error) {
	if len(content) > MaxEntryBytes {
		return Entry{}, fmt.Errorf("隔离区文件超过 %d MiB 上限", MaxEntryBytes>>20)
	}
	sum := sha256.Sum256(content)
	sha := hex.EncodeToString(sum[:])
	normalized, err := normalizeMeta(meta, sha)
	if err != nil {
		return Entry{}, err
	}
	root, err := s.openRoot()
	if err != nil {
		return Entry{}, err
	}
	defer root.Close()

	info, err := root.Lstat(sha)
	switch {
	case err == nil:
		if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return Entry{}, fmt.Errorf("隔离区条目 %s 不是普通目录", sha)
		}
		existing, err := readEntry(root, sha)
		if err != nil {
			return Entry{}, err
		}
		if !sameMeta(existing.Meta, normalized) {
			return Entry{}, fmt.Errorf("隔离区已存在同 SHA 但元数据不同的条目：%s", sha)
		}
		st, err := entryContentInfo(root, sha)
		if err != nil {
			return Entry{}, err
		}
		if st.Size() != int64(len(content)) {
			return Entry{}, fmt.Errorf("隔离区条目 %s 的已有正文长度不一致", sha)
		}
		existing.Dir = s.entryDir(sha)
		existing.Size = st.Size()
		return existing, nil
	case errors.Is(err, os.ErrNotExist):
		// A new entry; create it below.
	default:
		return Entry{}, fmt.Errorf("检查隔离区条目失败：%w", err)
	}

	if err := root.Mkdir(sha, 0o700); err != nil {
		return Entry{}, fmt.Errorf("创建隔离区条目失败：%w", err)
	}
	entry := Entry{
		SHA:       sha,
		Dir:       s.entryDir(sha),
		Size:      int64(len(content)),
		Meta:      normalized,
		CreatedAt: time.Now().UTC(),
	}
	if err := writeRegular(root, sha+"/content", content); err != nil {
		_ = root.RemoveAll(sha)
		return Entry{}, fmt.Errorf("写入隔离区正文失败：%w", err)
	}
	raw, err := json.MarshalIndent(toFileEntry(entry), "", "  ")
	if err != nil {
		_ = root.RemoveAll(sha)
		return Entry{}, fmt.Errorf("编码隔离区元数据失败：%w", err)
	}
	if err := writeRegular(root, sha+"/meta.json", append(raw, '\n')); err != nil {
		_ = root.RemoveAll(sha)
		return Entry{}, fmt.Errorf("写入隔离区元数据失败：%w", err)
	}
	return entry, nil
}

// Get reads one quarantined file. The stored bytes are checked against the
// directory name, so a replaced file cannot masquerade as another SHA.
func (s *Store) Get(sha string) ([]byte, error) {
	if err := checkSHA(sha); err != nil {
		return nil, err
	}
	root, err := s.openRoot()
	if err != nil {
		return nil, err
	}
	defer root.Close()
	if _, err := entryDirInfo(root, sha); err != nil {
		return nil, err
	}
	if _, err := entryContentInfo(root, sha); err != nil {
		return nil, err
	}
	f, err := root.OpenFile(sha+"/content", os.O_RDONLY, 0)
	if err != nil {
		return nil, fmt.Errorf("读取隔离区正文失败：%w", err)
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, MaxEntryBytes+1))
	if err != nil {
		return nil, fmt.Errorf("读取隔离区正文失败：%w", err)
	}
	if len(data) > MaxEntryBytes {
		return nil, fmt.Errorf("隔离区文件超过 %d MiB 上限", MaxEntryBytes>>20)
	}
	sum := sha256.Sum256(data)
	if got := hex.EncodeToString(sum[:]); got != sha {
		return nil, fmt.Errorf("隔离区内容校验失败：期望 %s，实际 %s", sha, got)
	}
	return data, nil
}

// Entry reads the stored metadata of one quarantined file.
func (s *Store) Entry(sha string) (Entry, error) {
	if err := checkSHA(sha); err != nil {
		return Entry{}, err
	}
	root, err := s.openRoot()
	if err != nil {
		return Entry{}, err
	}
	defer root.Close()
	if _, err := entryDirInfo(root, sha); err != nil {
		return Entry{}, err
	}
	entry, err := readEntry(root, sha)
	if err != nil {
		return Entry{}, err
	}
	st, err := entryContentInfo(root, sha)
	if err != nil {
		return Entry{}, err
	}
	entry.Dir = s.entryDir(sha)
	entry.Size = st.Size()
	return entry, nil
}

func (s *Store) openRoot() (*os.Root, error) {
	dir := strings.TrimSpace(s.Dir)
	if dir == "" {
		return nil, errors.New("隔离区目录为空")
	}
	dir = filepath.Clean(dir)
	if info, err := os.Lstat(dir); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("隔离区目录不能是符号链接：%s", dir)
		}
		if !info.IsDir() {
			return nil, fmt.Errorf("隔离区路径不是目录：%s", dir)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("检查隔离区目录失败：%w", err)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("创建隔离区目录失败：%w", err)
	}
	// A caller may hand us an existing shared directory. The quarantine root is
	// private material, so its mode is part of the contract, not inherited.
	if err := os.Chmod(dir, 0o700); err != nil {
		return nil, fmt.Errorf("设置隔离区目录权限失败：%w", err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, fmt.Errorf("打开隔离区目录失败：%w", err)
	}
	return root, nil
}

func (s *Store) entryDir(sha string) string {
	return filepath.Join(filepath.Clean(strings.TrimSpace(s.Dir)), sha)
}

func checkSHA(sha string) error {
	if len(sha) != 64 {
		return fmt.Errorf("隔离区 SHA 非法：%q", sha)
	}
	for i := 0; i < len(sha); i++ {
		c := sha[i]
		if !('0' <= c && c <= '9') && !('a' <= c && c <= 'f') {
			return fmt.Errorf("隔离区 SHA 非法：%q", sha)
		}
	}
	return nil
}

func normalizeMeta(meta Meta, sha string) (Meta, error) {
	if strings.TrimSpace(meta.SHA) == "" {
		meta.SHA = sha
		return meta, nil
	}
	if err := checkSHA(meta.SHA); err != nil {
		return Meta{}, fmt.Errorf("隔离区元数据 SHA 非法：%w", err)
	}
	if meta.SHA != sha {
		return Meta{}, fmt.Errorf("隔离区元数据 SHA 与内容不一致：%s != %s", meta.SHA, sha)
	}
	return meta, nil
}

func sameMeta(a, b Meta) bool {
	return a.Repo == b.Repo && a.Path == b.Path && a.Ref == b.Ref && a.SHA == b.SHA && a.URL == b.URL
}

func toFileEntry(e Entry) entryFile {
	return entryFile{SHA: e.SHA, Dir: e.Dir, Size: e.Size, Meta: e.Meta, CreatedAt: e.CreatedAt}
}

func entryDirInfo(root *os.Root, sha string) (os.FileInfo, error) {
	info, err := root.Lstat(sha)
	if err != nil {
		return nil, fmt.Errorf("读取隔离区条目失败：%w", err)
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("隔离区条目 %s 不是普通目录", sha)
	}
	return info, nil
}

func entryContentInfo(root *os.Root, sha string) (os.FileInfo, error) {
	info, err := root.Lstat(sha + "/content")
	if err != nil {
		return nil, fmt.Errorf("读取隔离区正文失败：%w", err)
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("隔离区正文 %s/content 不是普通文件", sha)
	}
	return info, nil
}

func readEntry(root *os.Root, sha string) (Entry, error) {
	info, err := root.Lstat(sha + "/meta.json")
	if err != nil {
		return Entry{}, fmt.Errorf("读取隔离区元数据失败：%w", err)
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return Entry{}, fmt.Errorf("隔离区元数据 %s/meta.json 不是普通文件", sha)
	}
	f, err := root.OpenFile(sha+"/meta.json", os.O_RDONLY, 0)
	if err != nil {
		return Entry{}, fmt.Errorf("读取隔离区元数据失败：%w", err)
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, 1<<20))
	if err != nil {
		return Entry{}, fmt.Errorf("读取隔离区元数据失败：%w", err)
	}
	var stored entryFile
	if err := json.Unmarshal(data, &stored); err != nil {
		return Entry{}, fmt.Errorf("隔离区元数据无法解析：%w", err)
	}
	if stored.SHA != sha || stored.CreatedAt.IsZero() {
		return Entry{}, fmt.Errorf("隔离区元数据与条目 %s 不一致", sha)
	}
	normalized, err := normalizeMeta(stored.Meta, sha)
	if err != nil {
		return Entry{}, err
	}
	return Entry{SHA: sha, Dir: stored.Dir, Size: stored.Size, Meta: normalized, CreatedAt: stored.CreatedAt}, nil
}

// writeRegular refuses to replace an existing file and refuses symlinks. The
// root already confines the name to the store; O_EXCL closes the last TOCTOU
// window where a symlink could be swapped in between Lstat and OpenFile.
func writeRegular(root *os.Root, name string, data []byte) error {
	if info, err := root.Lstat(name); err == nil {
		if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("目标不是普通文件：%s", name)
		}
		return fmt.Errorf("目标已存在：%s", name)
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	f, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}
