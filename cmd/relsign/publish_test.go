// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"next-terminal/server/release"
)

// testRelease builds a signed release directory with a test key and makes
// the publish commands trust that key.
func testRelease(t *testing.T, version string) (dir, key string) {
	t.Helper()
	root := t.TempDir()
	key = filepath.Join(root, "release.key")
	pub := filepath.Join(root, "release.pem")
	if err := keygen([]string{"-out", key, "-pub", pub}); err != nil {
		t.Fatal(err)
	}
	pem, _ := os.ReadFile(pub)
	v, err := release.NewVerifier(pem)
	if err != nil {
		t.Fatal(err)
	}
	old := trustedVerifier
	trustedVerifier = func() *release.Verifier { return v }
	t.Cleanup(func() { trustedVerifier = old })

	dir = filepath.Join(root, "releases")
	os.MkdirAll(filepath.Join(dir, version), 0o755)
	os.MkdirAll(filepath.Join(dir, "images"), 0o755)
	pkg := filepath.Join(dir, version, "bastion-"+version+"-linux-amd64.tar.gz")
	os.WriteFile(pkg, []byte("package "+version), 0o644)
	img := filepath.Join(dir, "images", "postgres-abc.image.tar.gz")
	writeImageTarball(t, img, true, "sha256:"+strings.Repeat("4", 64))
	if err := sign([]string{"-key", key, pkg, img}); err != nil {
		t.Fatal(err)
	}
	if err := manifest([]string{"-key", key, "-version", version, "-out", filepath.Join(dir, "latest.json"), "-notes-dir", testNotes(t, version),
		"server:linux:amd64=" + pkg, "image:linux:amd64:postgres:17-alpine=" + img}); err != nil {
		t.Fatal(err)
	}
	return dir, key
}

// testNotes returns a notes directory with an entry for version.
func testNotes(t *testing.T, version string) string {
	t.Helper()
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, version+".zh.md"), []byte("<!-- published: 2026-12-24 -->\n<!-- summary: 摘要 -->\n## 新增\n\n- 甲\n"), 0o644)
	os.WriteFile(filepath.Join(dir, version+".en.md"), []byte("<!-- summary: Summary -->\n## New\n\n- A\n"), 0o644)
	return dir
}

// flatten copies every release file into one directory, like GitHub assets.
func flatten(t *testing.T, dir string) string {
	t.Helper()
	m, err := readVerifiedManifest(dir)
	if err != nil {
		t.Fatal(err)
	}
	out := t.TempDir()
	for _, f := range releaseFiles(m) {
		b, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(f)))
		if err != nil {
			t.Fatal(err)
		}
		os.WriteFile(filepath.Join(out, filepath.Base(f)), b, 0o644)
	}
	return out
}

func TestLayoutRebuildsAndVerifies(t *testing.T) {
	dir, _ := testRelease(t, "1.3.0")
	assetsDir := flatten(t, dir)

	out := filepath.Join(t.TempDir(), "out")
	if err := layout([]string{"-from", assetsDir, "-to", out}); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"latest.json", "latest.json.sig", "1.3.0/bastion-1.3.0-linux-amd64.tar.gz.sig", "images/postgres-abc.image.tar.gz"} {
		want, _ := os.ReadFile(filepath.Join(dir, filepath.FromSlash(f)))
		got, err := os.ReadFile(filepath.Join(out, filepath.FromSlash(f)))
		if err != nil || string(got) != string(want) {
			t.Errorf("%s not rebuilt: %v", f, err)
		}
	}

	// A modified package, a missing signature and a forged manifest are refused.
	bad := flatten(t, dir)
	os.WriteFile(filepath.Join(bad, "bastion-1.3.0-linux-amd64.tar.gz"), []byte("package 1.3.1"), 0o644)
	if err := layout([]string{"-from", bad, "-to", filepath.Join(t.TempDir(), "o")}); err == nil {
		t.Error("modified package accepted")
	}
	bad = flatten(t, dir)
	os.Remove(filepath.Join(bad, "postgres-abc.image.tar.gz.sig"))
	if err := layout([]string{"-from", bad, "-to", filepath.Join(t.TempDir(), "o")}); err == nil {
		t.Error("missing signature accepted")
	}
	bad = flatten(t, dir)
	raw, _ := os.ReadFile(filepath.Join(bad, "latest.json"))
	os.WriteFile(filepath.Join(bad, "latest.json"), []byte(strings.Replace(string(raw), "1.3.0", "1.3.9", 1)), 0o644)
	if err := layout([]string{"-from", bad, "-to", filepath.Join(t.TempDir(), "o")}); err == nil {
		t.Error("forged manifest accepted")
	}
}

func TestLayoutRefusesOlderThanPublished(t *testing.T) {
	published, _ := testRelease(t, "1.4.0")
	pubRaw, _ := os.ReadFile(filepath.Join(published, "latest.json"))
	pubSig, _ := os.ReadFile(filepath.Join(published, "latest.json.sig"))
	missing := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if missing {
			http.Error(w, "AccessDenied", http.StatusForbidden)
			return
		}
		if strings.HasSuffix(r.URL.Path, ".sig") {
			w.Write(pubSig)
			return
		}
		w.Write(pubRaw)
	}))
	defer srv.Close()

	// Same test key signs the older release (trustedVerifier now trusts the
	// key of the second testRelease, so re-sign the published pair with it).
	older, key := testRelease(t, "1.3.0")
	if err := manifest([]string{"-key", key, "-version", "1.4.0", "-out", filepath.Join(published, "latest.json"), "-notes-dir", testNotes(t, "1.4.0"),
		"server:linux:amd64=" + filepath.Join(published, "1.4.0", "bastion-1.4.0-linux-amd64.tar.gz")}); err != nil {
		t.Fatal(err)
	}
	pubRaw, _ = os.ReadFile(filepath.Join(published, "latest.json"))
	pubSig, _ = os.ReadFile(filepath.Join(published, "latest.json.sig"))

	url := srv.URL + "/releases/latest.json"
	err := layout([]string{"-from", flatten(t, older), "-to", filepath.Join(t.TempDir(), "o"), "-current", url})
	if err == nil || !strings.Contains(err.Error(), "1.4.0 is already published") {
		t.Fatalf("older release: %v", err)
	}
	missing = true // nothing published yet: allowed
	if err := layout([]string{"-from", flatten(t, older), "-to", filepath.Join(t.TempDir(), "o"), "-current", url}); err != nil {
		t.Fatalf("first release: %v", err)
	}
}
