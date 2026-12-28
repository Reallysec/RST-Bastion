// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package main

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"next-terminal/server/release"
)

// prune deletes releases that are no longer offered from the COS release
// bucket, so storage does not grow with every release. Run it after upload,
// with the same local release directory. It deletes only:
//
//   - files in version directories (MAJOR.MINOR.PATCH/) other than the -keep
//     newest releases, the version latest.json names and its
//     min_upgrade_from (customers are sent there first); pre-release
//     directories go once they are older than every kept release;
//   - files in images/ that latest.json does not reference.
//
// Everything else under the prefix stays. Deleting is permanent (the bucket
// has no versioning). Needs cos:GetBucket and cos:DeleteObject besides the
// upload permissions.
func prune(args []string) error {
	fs := flag.NewFlagSet("prune", flag.ExitOnError)
	dir := fs.String("dir", "dist/releases", "local release directory (holds the latest.json that was just uploaded)")
	bucket := fs.String("bucket", "", "COS bucket (required)")
	region := fs.String("region", "", "COS region (required)")
	prefix := fs.String("prefix", "releases/rst-bastion/", "object key prefix (releases/<product>/)")
	keep := fs.Int("keep", 3, "version directories to keep, newest first")
	dry := fs.Bool("dry-run", false, "list what would be deleted")
	_ = fs.Parse(args)
	if *bucket == "" || *region == "" {
		return errors.New("prune: -bucket and -region are required")
	}
	c := &cosClient{
		id:  os.Getenv("RST_COS_SECRET_ID"),
		key: os.Getenv("RST_COS_SECRET_KEY"),
		// The regional endpoint, also from CI: these are small requests, and
		// the acceleration endpoint upload uses is for object transfers.
		host: *bucket + ".cos." + *region + ".myqcloud.com",
		http: &http.Client{Timeout: time.Minute},
		now:  time.Now,
	}
	if c.id == "" || c.key == "" {
		return errors.New("prune: set RST_COS_SECRET_ID and RST_COS_SECRET_KEY")
	}
	return pruneBucket(context.Background(), c, *dir, *prefix, *keep, *dry)
}

// pruneBucket checks the local release directory against the bucket and
// deletes what prunePlan returns.
func pruneBucket(ctx context.Context, c *cosClient, dir, prefix string, keep int, dry bool) error {
	if !strings.HasPrefix(prefix, "releases/") || !strings.HasSuffix(prefix, "/") || len(prefix) <= len("releases/") {
		return fmt.Errorf("prune: prefix %q is not releases/<product>/", prefix)
	}
	m, err := readVerifiedManifest(dir)
	if err != nil {
		return fmt.Errorf("prune: %w", err)
	}
	local, err := os.ReadFile(filepath.Join(dir, "latest.json"))
	if err != nil {
		return fmt.Errorf("prune: %w", err)
	}
	// Only the manifest customers are being served says what is still needed:
	// a stale local directory, or another product's prefix, stops here.
	live, err := c.get(ctx, prefix+"latest.json")
	if err != nil {
		return err
	}
	if !bytes.Equal(live, local) {
		return fmt.Errorf("prune: %slatest.json in the bucket is not the one in %s; nothing deleted", prefix, dir)
	}
	keys, err := c.list(ctx, prefix)
	if err != nil {
		return err
	}
	rels := make([]string, 0, len(keys))
	for _, k := range keys {
		rels = append(rels, strings.TrimPrefix(k, prefix))
	}
	del, err := prunePlan(*m, rels, keep)
	if err != nil {
		return err
	}
	for _, rel := range del {
		k := prefix + rel
		if dry {
			fmt.Printf("would  delete %s\n", k)
			continue
		}
		if err := c.remove(ctx, k); err != nil {
			return err
		}
		fmt.Printf("delete %s\n", k)
	}
	fmt.Printf("prune: %d of %d objects under %s deleted (dry run: %v)\n", len(del), len(rels), prefix, dry)
	return nil
}

// prunePlan returns the objects to delete, given the published manifest and
// the object names under the product prefix (relative to it).
func prunePlan(m release.Manifest, rels []string, keep int) ([]string, error) {
	if keep < 1 {
		return nil, errors.New("prune: -keep must be at least 1")
	}
	referenced := map[string]bool{}
	for _, p := range m.Packages {
		// upload writes relative paths only. Anything else could name a file
		// in this bucket in a form the comparison below would miss.
		if err := checkRelative(p.URL); err != nil {
			return nil, fmt.Errorf("prune: %w", err)
		}
		referenced[p.URL] = true
	}
	versions := map[string]release.Version{}
	for _, rel := range rels {
		if top, _, ok := strings.Cut(rel, "/"); ok {
			if v, ok := versionDir(top); ok {
				versions[top] = v
			}
		}
	}
	// A wrong prefix or manifest must not empty another product's directory.
	if _, ok := versions[m.Version]; !ok {
		return nil, fmt.Errorf("prune: no %s/ directory in the bucket for the version in latest.json", m.Version)
	}
	// -keep counts releases only, so release candidates never push out the
	// previous release.
	var names []string
	for n, v := range versions {
		if len(v.Pre) == 0 {
			names = append(names, n)
		}
	}
	sort.Slice(names, func(i, j int) bool { return versions[names[i]].Cmp(versions[names[j]]) > 0 })
	names = names[:min(keep, len(names))]
	kept := map[string]bool{m.Version: true}
	for _, n := range names {
		kept[n] = true
	}
	// The manifest accepts "v1.3.0" or "1.3.0+build" here: match the
	// directory by version, not by spelling.
	if m.MinUpgradeFrom != "" {
		from, err := release.ParseVersion(m.MinUpgradeFrom)
		if err != nil {
			return nil, fmt.Errorf("prune: min_upgrade_from in latest.json: %w", err)
		}
		for n, v := range versions {
			if v.Cmp(from) == 0 {
				kept[n] = true
			}
		}
	}
	if len(names) > 0 {
		oldest := versions[names[len(names)-1]]
		for n, v := range versions {
			if len(v.Pre) > 0 && v.Cmp(oldest) > 0 {
				kept[n] = true
			}
		}
	}
	var del []string
	for _, rel := range rels {
		top, _, ok := strings.Cut(rel, "/")
		// A referenced file keeps its detached signature.
		if !ok || referenced[rel] || referenced[strings.TrimSuffix(rel, ".sig")] {
			continue
		}
		if _, isVersion := versions[top]; (isVersion && !kept[top]) || top == "images" {
			del = append(del, rel)
		}
	}
	sort.Strings(del)
	return del, nil
}

// versionDir accepts exactly MAJOR.MINOR.PATCH[-pre]: the directory names
// upload writes.
func versionDir(name string) (release.Version, bool) {
	if strings.HasPrefix(name, "v") || strings.ContainsAny(name, "+ \t") {
		return release.Version{}, false
	}
	v, err := release.ParseVersion(name)
	return v, err == nil
}

// list returns every object key under prefix.
func (c *cosClient) list(ctx context.Context, prefix string) ([]string, error) {
	var keys []string
	marker := ""
	for {
		q := url.Values{"prefix": {prefix}}
		if marker != "" {
			q.Set("marker", marker)
		}
		var r struct {
			IsTruncated bool
			NextMarker  string
			Contents    []struct{ Key string }
		}
		err := retry(ctx, "list "+prefix, func() error {
			resp, err := c.do(ctx, http.MethodGet, "", q, nil, nil, 0)
			if err != nil {
				return err
			}
			defer resp.Body.Close()
			if err := statusError(resp); err != nil {
				return err
			}
			r.Contents = nil
			return xml.NewDecoder(io.LimitReader(resp.Body, 64<<20)).Decode(&r)
		})
		if err != nil {
			return nil, err
		}
		for _, o := range r.Contents {
			if !strings.HasPrefix(o.Key, prefix) {
				return nil, fmt.Errorf("list %s: unexpected key %q", prefix, o.Key)
			}
			keys = append(keys, o.Key)
		}
		if !r.IsTruncated {
			return keys, nil
		}
		if marker = r.NextMarker; marker == "" {
			if len(r.Contents) == 0 {
				return nil, fmt.Errorf("list %s: truncated without a marker", prefix)
			}
			marker = r.Contents[len(r.Contents)-1].Key
		}
	}
}

// get returns a small object's content.
func (c *cosClient) get(ctx context.Context, key string) ([]byte, error) {
	var b []byte
	err := retry(ctx, "GET "+key, func() error {
		resp, err := c.do(ctx, http.MethodGet, key, nil, nil, nil, 0)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		if err := statusError(resp); err != nil {
			return err
		}
		b, err = io.ReadAll(io.LimitReader(resp.Body, 16<<20))
		return err
	})
	return b, err
}

// remove deletes one object.
func (c *cosClient) remove(ctx context.Context, key string) error {
	return retry(ctx, "DELETE "+key, func() error {
		resp, err := c.do(ctx, http.MethodDelete, key, nil, nil, nil, 0)
		return expect(resp, err)
	})
}
