// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"next-terminal/server/release"
)

// Publishing through GitHub: the signed release is attached to a GitHub
// Release as flat files (assets), and CI rebuilds dist/releases from them
// (layout) and uploads that. The signing key never leaves the release
// machine; CI only holds the bucket upload credentials, and layout refuses
// anything that does not verify against the keys embedded in this build.

// trustedVerifier holds the keys published releases must verify against
// (the ones embedded in this build; tests substitute their own).
var trustedVerifier = release.DefaultVerifier

// releaseFiles lists latest.json, its signature and every package with its
// signature, as paths relative to dir (the manifest's directory).
func releaseFiles(m *release.Manifest) []string {
	files := []string{"latest.json", "latest.json.sig"}
	for _, p := range m.Packages {
		files = append(files, p.URL, p.URL+".sig")
	}
	return files
}

// assets: print the files of dist/releases to attach to a GitHub Release.
func assets(args []string) error {
	fs := flag.NewFlagSet("assets", flag.ExitOnError)
	dir := fs.String("dir", "dist/releases", "release directory holding latest.json")
	_ = fs.Parse(args)
	m, err := readVerifiedManifest(*dir)
	if err != nil {
		return err
	}
	seen := map[string]bool{}
	for _, f := range releaseFiles(m) {
		if err := checkRelative(f); err != nil {
			return err
		}
		if seen[path.Base(f)] {
			return fmt.Errorf("assets: two files named %s (GitHub release assets are flat)", path.Base(f))
		}
		seen[path.Base(f)] = true
		p := filepath.Join(*dir, filepath.FromSlash(f))
		if _, err := os.Stat(p); err != nil {
			return fmt.Errorf("assets: %w", err)
		}
		fmt.Println(filepath.ToSlash(p))
	}
	return nil
}

// layout: rebuild a release directory from flat assets, verifying everything.
func layout(args []string) error {
	fs := flag.NewFlagSet("layout", flag.ExitOnError)
	from := fs.String("from", "assets", "directory with the downloaded release assets (flat)")
	to := fs.String("to", "out", "release directory to create (upload with relsign upload -dir)")
	current := fs.String("current", "", "URL of the published latest.json; refuse to publish an older version")
	_ = fs.Parse(args)

	m, err := readVerifiedManifest(*from)
	if err != nil {
		return err
	}
	if *current != "" {
		if err := checkNotOlder(m, *current); err != nil {
			return err
		}
	}
	v := trustedVerifier()
	if err := os.MkdirAll(*to, 0o755); err != nil {
		return err
	}
	for _, f := range []string{"latest.json", "latest.json.sig"} {
		if err := copyFile(filepath.Join(*from, f), filepath.Join(*to, f)); err != nil {
			return err
		}
	}
	for _, p := range m.Packages {
		if err := checkRelative(p.URL); err != nil {
			return err
		}
		name := path.Base(p.URL)
		src := filepath.Join(*from, name)
		dst := filepath.Join(*to, filepath.FromSlash(p.URL))
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			return err
		}
		if err := copyFile(src, dst); err != nil {
			return err
		}
		sum, size, err := fileDigest(dst)
		if err != nil {
			return err
		}
		if size != p.Size || hex.EncodeToString(sum) != p.SHA256 {
			return fmt.Errorf("layout: %s does not match latest.json (size %d, want %d)", name, size, p.Size)
		}
		sig, err := os.ReadFile(src + ".sig")
		if err != nil {
			return fmt.Errorf("layout: %w", err)
		}
		if err := v.VerifyDigest(release.PurposeFile, sum, sig); err != nil {
			return fmt.Errorf("layout: %s: %w", name, err)
		}
		if err := copyFile(src+".sig", dst+".sig"); err != nil {
			return err
		}
		fmt.Printf("ok     %s\n", p.URL)
	}
	fmt.Printf("release %s laid out in %s (%d packages, all signatures valid)\n", m.Version, *to, len(m.Packages))
	return nil
}

// readVerifiedManifest reads dir/latest.json and checks its signature
// against the release keys embedded in this build.
func readVerifiedManifest(dir string) (*release.Manifest, error) {
	raw, err := os.ReadFile(filepath.Join(dir, "latest.json"))
	if err != nil {
		return nil, err
	}
	sig, err := os.ReadFile(filepath.Join(dir, "latest.json.sig"))
	if err != nil {
		return nil, err
	}
	m, err := trustedVerifier().VerifyManifest(raw, sig)
	if err != nil {
		return nil, fmt.Errorf("latest.json: %w", err)
	}
	return m, nil
}

// checkNotOlder fails when the published manifest at url is newer than m.
// A missing manifest (first release) is fine.
func checkNotOlder(m *release.Manifest, url string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	var cur *release.Manifest
	var err error
	for attempt := 1; attempt <= 3; attempt++ { // ride out transient network errors
		cur, err = release.FetchManifest(ctx, release.NewHTTPClient(20*time.Second), trustedVerifier(), url, "relsign")
		if err == nil || errors.Is(err, release.ErrBadSignature) || errors.Is(err, release.ErrInvalidManifest) ||
			isHTTPStatus(err, http.StatusNotFound) || isHTTPStatus(err, http.StatusForbidden) {
			break
		}
		time.Sleep(time.Duration(attempt) * 2 * time.Second)
	}
	switch {
	case err == nil:
	case errors.Is(err, release.ErrBadSignature) || errors.Is(err, release.ErrInvalidManifest):
		return fmt.Errorf("published manifest at %s does not verify: %w", url, err)
	case isHTTPStatus(err, http.StatusNotFound) || isHTTPStatus(err, http.StatusForbidden):
		// Nothing published yet (a private bucket answers 403 for a missing object).
		fmt.Printf("no published manifest at %s yet\n", url)
		return nil
	default:
		return fmt.Errorf("fetch published manifest: %w", err)
	}
	if release.Compare(m.Version, cur.Version) < 0 {
		return fmt.Errorf("refusing to publish %s: %s is already published", m.Version, cur.Version)
	}
	fmt.Printf("published: %s, publishing: %s\n", cur.Version, m.Version)
	return nil
}

func isHTTPStatus(err error, code int) bool {
	return err != nil && strings.Contains(err.Error(), fmt.Sprintf("HTTP %d", code))
}

func checkRelative(p string) error {
	if p == "" || path.IsAbs(p) || path.Clean(p) != p || p == ".." || strings.HasPrefix(p, "../") {
		return fmt.Errorf("unsafe path %q in latest.json", p)
	}
	return nil
}

func fileDigest(name string) ([]byte, int64, error) {
	f, err := os.Open(name)
	if err != nil {
		return nil, 0, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	return h.Sum(nil), n, err
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return fmt.Errorf("layout: %w", err)
	}
	defer in.Close()
	out, err := os.Create(dst)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}
