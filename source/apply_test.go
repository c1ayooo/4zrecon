package source

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"os"
	"path/filepath"
	"testing"
)

// GitHub tarball 的第一条常是 PAX global header（typeflag 'g'=103）——
// 必须跳过而不是把整包判非法（真实同步失败过一次）。
func TestExtractTarballSkipsPAXHeaders(t *testing.T) {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	if err := tw.WriteHeader(&tar.Header{
		Typeflag: tar.TypeXGlobalHeader, Name: "pax_global_header",
		PAXRecords: map[string]string{"comment": "deadbeef"},
	}); err != nil {
		t.Fatal(err)
	}
	body := []byte("id: x\ninfo:\n  name: X\n  severity: info\n")
	if err := tw.WriteHeader(&tar.Header{Name: "owner-repo-sha/pocs/x.yaml", Mode: 0o644, Size: int64(len(body))}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(body); err != nil {
		t.Fatal(err)
	}
	tw.Close()
	gz.Close()
	dest := t.TempDir()
	if err := ExtractTarball(buf.Bytes(), dest); err != nil {
		t.Fatalf("带 PAX 头的 tarball 应能解包: %v", err)
	}
	got, err := os.ReadFile(filepath.Join(dest, "pocs/x.yaml"))
	if err != nil {
		t.Fatalf("文件未解出: %v", err)
	}
	if !bytes.Equal(got, body) {
		t.Fatalf("内容不一致: %q", got)
	}
}
