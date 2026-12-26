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
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"next-terminal/server/release"
)

// upload publishes dist/releases/ to the Tencent Cloud COS release bucket:
// version directories and images first (an images/ object that already
// exists with the same SHA-256, recorded as x-cos-meta-sha256, is skipped:
// identical images share one file),
// then latest.json.sig and latest.json together, last, with no-cache so
// gateways never read a stale manifest. Credentials come from
// RST_COS_SECRET_ID / RST_COS_SECRET_KEY (a CAM sub-account limited to
// PutObject/HeadObject/GetObject and multipart upload on releases/*; Bastion lives
// under releases/rst-bastion/).
func upload(args []string) error {
	fs := flag.NewFlagSet("upload", flag.ExitOnError)
	dir := fs.String("dir", "dist/releases", "local release directory (holds latest.json)")
	bucket := fs.String("bucket", "", "COS bucket (required)")
	region := fs.String("region", "", "COS region (required)")
	accelerate := fs.Bool("accelerate", false, "use the COS global acceleration endpoint (bucket must have it enabled); for uploads from outside mainland China, e.g. GitHub runners")
	prefix := fs.String("prefix", "releases/rst-bastion/", "object key prefix")
	dry := fs.Bool("dry-run", false, "list what would be uploaded")
	_ = fs.Parse(args)
	if *bucket == "" || *region == "" {
		return errors.New("upload: -bucket and -region are required")
	}

	c := &cosClient{
		id:   os.Getenv("RST_COS_SECRET_ID"),
		key:  os.Getenv("RST_COS_SECRET_KEY"),
		host: *bucket + ".cos." + *region + ".myqcloud.com",
		// Each request is at most one 8 MB part: a stalled one times out and is retried.
		http:     &http.Client{Timeout: 10 * time.Minute},
		now:      time.Now,
		endpoint: "",
	}
	if *accelerate {
		c.host = *bucket + ".cos.accelerate.myqcloud.com"
	}
	if !*dry && (c.id == "" || c.key == "") {
		return errors.New("upload: set RST_COS_SECRET_ID and RST_COS_SECRET_KEY")
	}
	plan, err := uploadPlan(*dir)
	if err != nil {
		return err
	}
	ctx := context.Background()
	for _, rel := range plan {
		k := *prefix + rel
		local := filepath.Join(*dir, filepath.FromSlash(rel))
		fi, err := os.Stat(local)
		if err != nil {
			return err
		}
		sum, err := fileSHA256(local)
		if err != nil {
			return err
		}
		if strings.HasPrefix(rel, "images/") && !*dry {
			if remote, ok, err := c.head(ctx, k); err != nil {
				return err
			} else if ok && remote == sum {
				fmt.Printf("skip   %s (identical file already uploaded)\n", k)
				continue
			}
		}
		if *dry {
			fmt.Printf("would  %s (%d bytes)\n", k, fi.Size())
			continue
		}
		start := time.Now()
		var extra http.Header
		if rel == "latest.json" {
			// One GET then returns the manifest and its signature (release.SigHeader);
			// latest.json.sig stays for older clients and mirrors.
			sig, err := os.ReadFile(filepath.Join(*dir, "latest.json.sig"))
			if err != nil {
				return err
			}
			extra = http.Header{release.SigHeader: {strings.TrimSpace(string(sig))}}
		}
		if err := c.put(ctx, k, local, fi.Size(), sum, extra); err != nil {
			return err
		}
		fmt.Printf("put    %s (%d bytes, %s)\n", k, fi.Size(), time.Since(start).Round(time.Second))
	}
	return nil
}

// uploadPlan lists files under dir relative to it, slash-separated: every
// file except the manifest pair, sorted, then latest.json.sig, latest.json.
func uploadPlan(dir string) ([]string, error) {
	for _, f := range []string{"latest.json", "latest.json.sig"} {
		if _, err := os.Stat(filepath.Join(dir, f)); err != nil {
			return nil, fmt.Errorf("upload: %w", err)
		}
	}
	var files []string
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, err := filepath.Rel(dir, p)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if rel != "latest.json" && rel != "latest.json.sig" {
			files = append(files, rel)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Strings(files)
	return append(files, "latest.json.sig", "latest.json"), nil
}

func contentType(name string) string {
	switch {
	case strings.HasSuffix(name, ".json"):
		return "application/json"
	case strings.HasSuffix(name, ".sig"):
		return "text/plain; charset=utf-8"
	case strings.HasSuffix(name, ".tar.gz"):
		return "application/gzip"
	default:
		return "application/octet-stream"
	}
}

func fileSHA256(name string) (string, error) {
	f, err := os.Open(name)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
