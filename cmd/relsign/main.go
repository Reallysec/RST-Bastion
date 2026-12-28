// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

// Command relsign manages Bastion release signing (vendor side).
//
//	relsign keygen   -out release.key [-pub server/release/keys/release-2026.pem]
//	relsign sign     -key release.key FILE...                 # writes FILE.sig
//	relsign verify   [-pub key.pem] [-manifest] FILE           # checks FILE.sig
//	relsign manifest -key release.key -version V -out dist/releases/latest.json \
//	    [-notes-dir server/release/notes] [-min-upgrade-from V] ARTIFACT...
//	relsign notes    -version V [-out release-notes.json]      # check the release notes and write them for the offline package
//	relsign rootfs   FILE                                      # print a saved image's identity (see server/release/image.go)
//	relsign upload   -bucket B -region R [-dir dist/releases] [-dry-run] # publish to the COS release bucket (RST_COS_SECRET_ID/KEY)
//	relsign prune    -bucket B -region R [-dir dist/releases] [-keep 3] [-dry-run] # delete old versions and unreferenced images from the bucket
//	relsign assets   [-dir dist/releases]                      # list the files to attach to a GitHub Release
//	relsign layout   -from assets -to out [-current URL]       # rebuild and verify a release dir from GitHub Release assets
//
// ARTIFACT is server:OS:ARCH=PATH for offline packages, and
// image:OS:ARCH:NAME:TAG=PATH for image tarballs (`docker save` output, one
// image each; its identity is read from the tarball). PATH must lie
// under the manifest's directory; its URL in latest.json is the path
// relative to latest.json. The manifest signature goes to latest.json.sig.
// See server/release for the signature scheme.
package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"next-terminal/server/release"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	var err error
	args := os.Args[2:]
	switch os.Args[1] {
	case "keygen":
		err = keygen(args)
	case "sign":
		err = sign(args)
	case "verify":
		err = verify(args)
	case "manifest":
		err = manifest(args)
	case "upload":
		err = upload(args)
	case "prune":
		err = prune(args)
	case "notes":
		err = notes(args)
	case "assets":
		err = assets(args)
	case "layout":
		err = layout(args)
	case "rootfs":
		if len(args) != 1 {
			usage()
		}
		var id string
		if id, err = release.TarballRootFS(args[0]); err == nil {
			fmt.Println(id)
		}
	default:
		usage()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "relsign:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: relsign keygen|sign|verify|manifest|notes|rootfs|assets|layout|upload|prune [flags] (see go doc ./cmd/relsign)")
	os.Exit(2)
}

func keygen(args []string) error {
	fs := flag.NewFlagSet("keygen", flag.ExitOnError)
	out := fs.String("out", "", "private key file to create (mode 0600; keep it offline)")
	pubOut := fs.String("pub", "", "optional: also write the public key PEM here (e.g. server/release/keys/release-2026.pem)")
	_ = fs.Parse(args)
	if *out == "" {
		return errors.New("keygen: -out is required")
	}
	pub, priv, err := release.GenerateKey()
	if err != nil {
		return err
	}
	f, err := os.OpenFile(*out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("keygen: %w (refusing to overwrite an existing key)", err)
	}
	if _, err := f.Write(priv); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if *pubOut != "" {
		if err := os.WriteFile(*pubOut, pub, 0o644); err != nil {
			return err
		}
	}
	fmt.Fprintf(os.Stderr, "private key written to %s (keep it offline, never commit it)\n", *out)
	fmt.Fprintln(os.Stderr, "embed this public key as server/release/keys/<name>.pem:")
	_, err = os.Stdout.Write(pub)
	return err
}

func loadKey(path string) (ed25519.PrivateKey, error) {
	if path == "" {
		return nil, errors.New("-key is required (or set BASTION_RELEASE_KEY)")
	}
	if strings.HasPrefix(path, "op://") {
		// 1Password secret reference: read the key with the op CLI, keep it in memory only.
		out, err := exec.Command("op", "read", path).Output()
		if err != nil {
			var ee *exec.ExitError
			if errors.As(err, &ee) && len(ee.Stderr) > 0 {
				return nil, fmt.Errorf("op read %s: %s", path, strings.TrimSpace(string(ee.Stderr)))
			}
			return nil, fmt.Errorf("op read %s: %w (is the 1Password CLI installed and unlocked?)", path, err)
		}
		defer clear(out)
		return release.ParsePrivateKey(out)
	}
	return release.LoadPrivateKey(path)
}

func keyFlag(fs *flag.FlagSet) *string {
	return fs.String("key", os.Getenv("BASTION_RELEASE_KEY"), "release private key file or op:// reference (default $BASTION_RELEASE_KEY)")
}

func signFile(priv ed25519.PrivateKey, path string) ([]byte, int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, 0, err
	}
	defer f.Close()
	d, n, err := release.Digest(f)
	if err != nil {
		return nil, 0, err
	}
	if err := os.WriteFile(path+".sig", release.SignDigest(priv, release.PurposeFile, d), 0o644); err != nil {
		return nil, 0, err
	}
	return d, n, nil
}

func sign(args []string) error {
	fs := flag.NewFlagSet("sign", flag.ExitOnError)
	key := keyFlag(fs)
	_ = fs.Parse(args)
	priv, err := loadKey(*key)
	if err != nil {
		return err
	}
	if fs.NArg() == 0 {
		return errors.New("sign: no files")
	}
	for _, p := range fs.Args() {
		if _, _, err := signFile(priv, p); err != nil {
			return err
		}
		fmt.Println(p + ".sig")
	}
	return nil
}

func verify(args []string) error {
	fs := flag.NewFlagSet("verify", flag.ExitOnError)
	pubPath := fs.String("pub", "", "public key PEM (default: the keys embedded in this relsign build)")
	isManifest := fs.Bool("manifest", false, "FILE is latest.json (manifest signature)")
	_ = fs.Parse(args)
	if fs.NArg() != 1 {
		return errors.New("verify: exactly one FILE")
	}
	v := release.DefaultVerifier()
	if *pubPath != "" {
		pem, err := os.ReadFile(*pubPath)
		if err != nil {
			return err
		}
		if v, err = release.NewVerifier(pem); err != nil {
			return err
		}
	}
	path := fs.Arg(0)
	sig, err := os.ReadFile(path + ".sig")
	if err != nil {
		return err
	}
	if *isManifest {
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		m, err := v.VerifyManifest(raw, sig)
		if err != nil {
			return err
		}
		fmt.Printf("OK %s %s (%d packages)\n", m.Product, m.Version, len(m.Packages))
		return nil
	}
	if err := v.VerifyFile(path, sig); err != nil {
		return err
	}
	fmt.Println("OK", path)
	return nil
}

// loadNotes returns the notes to publish with version from dir
// (server/release/notes): its own and those of earlier versions.
func loadNotes(dir, version string) ([]release.Note, error) {
	all, err := release.LoadNotes(os.DirFS(dir))
	if err != nil {
		return nil, err
	}
	return release.NotesForRelease(all, version)
}

// notes writes release-notes.json for the offline package.
func notes(args []string) error {
	fs := flag.NewFlagSet("notes", flag.ExitOnError)
	dir := fs.String("dir", "server/release/notes", "directory with <version>.zh.md and <version>.en.md")
	version := fs.String("version", "", "release version (semver)")
	out := fs.String("out", "", "output file (default: only check)")
	_ = fs.Parse(args)
	list, err := loadNotes(*dir, *version)
	if err != nil {
		return err
	}
	raw, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return err
	}
	if len(raw) > release.MaxNotesSize {
		return fmt.Errorf("notes: %d bytes, more than %d", len(raw), release.MaxNotesSize)
	}
	if *out == "" {
		return nil
	}
	return os.WriteFile(*out, append(raw, '\n'), 0o644)
}

// parseArtifact turns KIND:OS:ARCH[:NAME:TAG]=PATH into an artifact
// whose URL is PATH relative to baseDir.
func parseArtifact(spec, baseDir string) (release.Artifact, error) {
	var a release.Artifact
	head, path, ok := strings.Cut(spec, "=")
	if !ok || path == "" {
		return a, fmt.Errorf("artifact %q: want KIND:OS:ARCH=PATH", spec)
	}
	parts := strings.Split(head, ":")
	switch {
	case len(parts) == 3 && parts[0] != release.KindImage:
		a.Kind, a.OS, a.Arch = parts[0], parts[1], parts[2]
	case len(parts) == 5 && parts[0] == release.KindImage:
		a.Kind, a.OS, a.Arch, a.Name, a.Tag = parts[0], parts[1], parts[2], parts[3], parts[4]
	default:
		return a, fmt.Errorf("artifact %q: want KIND:OS:ARCH=PATH or image:OS:ARCH:NAME:TAG=PATH", spec)
	}
	absBase, err := filepath.Abs(baseDir)
	if err != nil {
		return a, err
	}
	absPath, err := filepath.Abs(path)
	if err != nil {
		return a, err
	}
	rel, err := filepath.Rel(absBase, absPath)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return a, fmt.Errorf("artifact %s must be under %s (URLs are relative to latest.json)", path, baseDir)
	}
	a.URL = filepath.ToSlash(rel)
	f, err := os.Open(absPath)
	if err != nil {
		return a, err
	}
	defer f.Close()
	d, n, err := release.Digest(f)
	if err != nil {
		return a, err
	}
	a.Size, a.SHA256 = n, hex.EncodeToString(d)
	if a.Kind == release.KindImage {
		if a.RootFS, err = release.TarballRootFS(absPath); err != nil {
			return a, err
		}
	}
	return a, nil
}

func manifest(args []string) error {
	fs := flag.NewFlagSet("manifest", flag.ExitOnError)
	key := keyFlag(fs)
	version := fs.String("version", "", "release version (semver)")
	out := fs.String("out", "", "manifest path, e.g. dist/releases/latest.json")
	notesDir := fs.String("notes-dir", "server/release/notes", "directory with <version>.zh.md and <version>.en.md")
	minFrom := fs.String("min-upgrade-from", "", "oldest version that may upgrade directly (optional)")
	published := fs.String("published-at", "", "RFC 3339 time (default now)")
	_ = fs.Parse(args)
	if *out == "" {
		return errors.New("manifest: -out is required")
	}
	priv, err := loadKey(*key)
	if err != nil {
		return err
	}
	m := release.Manifest{Schema: release.ManifestSchema, Product: release.Product, Version: *version,
		MinUpgradeFrom: *minFrom, PublishedAt: time.Now().UTC().Truncate(time.Second), Packages: []release.Artifact{}}
	if *published != "" {
		if m.PublishedAt, err = time.Parse(time.RFC3339, *published); err != nil {
			return fmt.Errorf("-published-at: %w", err)
		}
	}
	if m.ReleaseNotes, err = loadNotes(*notesDir, *version); err != nil {
		return err
	}
	// Clients released before release_notes existed show these two.
	m.NotesZh, m.NotesEn = m.ReleaseNotes[0].NotesZh, m.ReleaseNotes[0].NotesEn
	for _, spec := range fs.Args() {
		a, err := parseArtifact(spec, filepath.Dir(*out))
		if err != nil {
			return err
		}
		m.Packages = append(m.Packages, a)
	}
	sort.SliceStable(m.Packages, func(i, j int) bool {
		a, b := m.Packages[i], m.Packages[j]
		return a.Kind+a.OS+a.Arch+a.Name < b.Kind+b.OS+b.Arch+b.Name
	})
	raw, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	if _, err := release.ParseManifest(raw); err != nil { // same validation the clients apply
		return err
	}
	// Self-check the signature with the matching public key.
	d := sha256.Sum256(raw)
	sig := release.SignDigest(priv, release.PurposeManifest, d[:])
	pubV := &release.Verifier{}
	if pubPEM, err := publicPEM(priv); err == nil {
		pubV, _ = release.NewVerifier(pubPEM)
	}
	if _, err := pubV.VerifyManifest(raw, sig); err != nil {
		return fmt.Errorf("manifest self-check: %w", err)
	}
	if !embeddedTrusts(raw, sig) {
		fmt.Fprintln(os.Stderr, "warning: this relsign build does not embed the public key of -key; clients built from this tree will reject the manifest")
	}
	if err := os.WriteFile(*out, raw, 0o644); err != nil {
		return err
	}
	if err := os.WriteFile(*out+".sig", sig, 0o644); err != nil {
		return err
	}
	fmt.Println(*out)
	fmt.Println(*out + ".sig")
	return nil
}

func embeddedTrusts(raw, sig []byte) bool {
	_, err := release.Verify(raw, sig)
	return err == nil
}

func publicPEM(priv ed25519.PrivateKey) ([]byte, error) {
	return release.PublicKeyPEM(priv.Public().(ed25519.PublicKey))
}
