// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"next-terminal/server/release"
)

func TestRelsignFlow(t *testing.T) {
	dir := t.TempDir()
	key := filepath.Join(dir, "release.key")
	pub := filepath.Join(dir, "release.pem")
	if err := keygen([]string{"-out", key, "-pub", pub}); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		if fi, _ := os.Stat(key); fi.Mode().Perm() != 0o600 {
			t.Fatalf("private key mode %v", fi.Mode().Perm())
		}
	}
	if err := keygen([]string{"-out", key}); err == nil {
		t.Fatal("keygen overwrote an existing key")
	}
	pubPEM, _ := os.ReadFile(pub)
	v, err := release.NewVerifier(pubPEM)
	if err != nil {
		t.Fatal(err)
	}

	// Release layout and manifest.
	rel := filepath.Join(dir, "releases")
	verDir := filepath.Join(rel, "1.2.0")
	imgDir := filepath.Join(rel, "images")
	_ = os.MkdirAll(verDir, 0o755)
	_ = os.MkdirAll(imgDir, 0o755)
	write := func(p, s string) string { _ = os.WriteFile(p, []byte(s), 0o644); return p }
	tarball := write(filepath.Join(verDir, "bastion-1.2.0-linux-amd64.tar.gz"), "tarball")
	img := filepath.Join(verDir, "bastion-1.2.0-linux-amd64.image.tar.gz")
	writeImageTarball(t, img, true, "sha256:"+strings.Repeat("1", 64))
	pg := filepath.Join(imgDir, "bastion-guacd-1.5.3-linux-amd64-abc.image.tar.gz")
	writeImageTarball(t, pg, false, "sha256:"+strings.Repeat("2", 64), "sha256:"+strings.Repeat("3", 64))
	notesDir := filepath.Join(dir, "notes")
	if err := os.Mkdir(notesDir, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, v := range []string{"1.1.0", "1.2.0", "1.3.0"} { // 1.3.0 is not released yet
		write(filepath.Join(notesDir, v+".zh.md"), "<!-- published: 2026-12-24 -->\n<!-- summary: 摘要 -->\n## 新增\n\n- 新版本 "+v+"\n")
		write(filepath.Join(notesDir, v+".en.md"), "<!-- summary: Summary -->\n## New\n\n- Version "+v+"\n")
	}
	out := filepath.Join(rel, "latest.json")
	pgID := release.RootFSDigest([]string{"sha256:" + strings.Repeat("2", 64), "sha256:" + strings.Repeat("3", 64)})
	err = manifest([]string{"-key", key, "-version", "1.2.0", "-out", out, "-notes-dir", notesDir, "-min-upgrade-from", "1.1.0",
		"server:linux:amd64=" + tarball,
		"image:linux:amd64:bastion:1.2.0=" + img,
		"image:linux:amd64:bastion-guacd:1.5.3=" + pg})
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(out)
	sig, _ := os.ReadFile(out + ".sig")
	m, err := v.VerifyManifest(raw, sig)
	if err != nil {
		t.Fatal(err)
	}
	if m.NotesZh != "## 新增\n\n- 新版本 1.2.0" || m.NotesEn != "## New\n\n- Version 1.2.0" || len(m.ReleaseNotes) != 2 || m.ReleaseNotes[0].Version != "1.2.0" || m.MinUpgradeFrom != "1.1.0" || len(m.Packages) != 3 {
		t.Fatalf("%+v", m)
	}
	if a := m.Find(release.KindServer, "linux", "amd64"); a == nil || a.URL != "1.2.0/bastion-1.2.0-linux-amd64.tar.gz" || a.Size != 7 {
		t.Fatalf("server artifact: %+v", a)
	}
	imgs := m.Images("linux", "amd64")
	if len(imgs) != 2 || imgs[1].Name != "bastion-guacd" || imgs[1].URL != "images/bastion-guacd-1.5.3-linux-amd64-abc.image.tar.gz" || imgs[1].RootFS != pgID {
		t.Fatalf("images: %+v", imgs)
	}

	// Artifacts outside the release directory are refused.
	if err := manifest([]string{"-key", key, "-version", "1.2.0", "-out", out, "-notes-dir", notesDir, "server:linux:arm64=" + filepath.Join(notesDir, "1.2.0.zh.md")}); err == nil {
		t.Fatal("artifact outside release dir accepted")
	}
	// sign + verify for a single file.
	if err := sign([]string{"-key", key, tarball}); err != nil {
		t.Fatal(err)
	}
	tsig, _ := os.ReadFile(tarball + ".sig")
	if err := v.VerifyFile(tarball, tsig); err != nil {
		t.Fatal(err)
	}
	if err := verify([]string{"-pub", pub, tarball}); err != nil {
		t.Fatal(err)
	}
	if err := verify([]string{"-pub", pub, "-manifest", out}); err != nil {
		t.Fatal(err)
	}
}

// writeImageTarball writes a minimal `docker save` tarball (OCI-style
// blobs/ layout, config before manifest.json as docker writes it).
func writeImageTarball(t *testing.T, file string, gzipped bool, diffIDs ...string) {
	t.Helper()
	cfg, _ := json.Marshal(map[string]any{"architecture": "amd64", "rootfs": map[string]any{"type": "layers", "diff_ids": diffIDs}})
	man, _ := json.Marshal([]map[string]any{{"Config": "blobs/sha256/cfg", "RepoTags": []string{"x:1"}}})
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, e := range []struct {
		name string
		body []byte
	}{{"blobs/sha256/layer", []byte("layer-bytes")}, {"blobs/sha256/cfg", cfg}, {"manifest.json", man}} {
		_ = tw.WriteHeader(&tar.Header{Name: e.name, Mode: 0o644, Size: int64(len(e.body)), Typeflag: tar.TypeReg})
		_, _ = tw.Write(e.body)
	}
	_ = tw.Close()
	out := buf.Bytes()
	if gzipped {
		var z bytes.Buffer
		zw := gzip.NewWriter(&z)
		_, _ = zw.Write(out)
		_ = zw.Close()
		out = z.Bytes()
	}
	if err := os.WriteFile(file, out, 0o644); err != nil {
		t.Fatal(err)
	}
}
