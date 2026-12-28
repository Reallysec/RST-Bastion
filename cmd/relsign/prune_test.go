// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package main

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"next-terminal/server/release"
)

func TestPrunePlan(t *testing.T) {
	m := release.Manifest{Version: "0.10.0", Packages: []release.Artifact{
		{URL: "0.10.0/bastion-0.10.0-linux-amd64.tar.gz"},
		{URL: "images/guacd-new.image.tar.gz"},
	}}
	rels := []string{
		"latest.json", "latest.json.sig", "notes.json",
		"0.10.0/bastion-0.10.0-linux-amd64.tar.gz", "0.10.0/bastion-0.10.0-linux-amd64.tar.gz.sig",
		"0.9.0/a.tar.gz", "0.8.0/a.tar.gz", "0.7.1/a.tar.gz", "0.7.1/a.tar.gz.sig", "0.3.0/a.tar.gz",
		"0.10.0-rc.1/a.tar.gz",
		"images/guacd-new.image.tar.gz", "images/guacd-new.image.tar.gz.sig", "images/guacd-old.image.tar.gz",
		"v0.1.0/a.tar.gz", "latest/a.tar.gz", "notes/0.1.0/x.md", "1.2/a.tar.gz",
	}
	del, err := prunePlan(m, rels, 3)
	if err != nil {
		t.Fatal(err)
	}
	// 0.10.0, 0.9.0 and 0.8.0 are the three newest releases; 0.10.0-rc.1 is
	// newer than the oldest of them and stays.
	want := "0.3.0/a.tar.gz,0.7.1/a.tar.gz,0.7.1/a.tar.gz.sig,images/guacd-old.image.tar.gz"
	if got := strings.Join(del, ","); got != want {
		t.Fatalf("delete = %s", got)
	}
}

func TestPrunePlanKeepsSignaturesOfReferencedImages(t *testing.T) {
	m := release.Manifest{Version: "1.0.0", Packages: []release.Artifact{{URL: "images/guacd.image.tar.gz"}}}
	del, err := prunePlan(m, []string{"1.0.0/a.tar.gz", "images/guacd.image.tar.gz", "images/guacd.image.tar.gz.sig"}, 3)
	if err != nil || len(del) != 0 {
		t.Fatalf("delete = %v, %v", del, err)
	}
}

func TestPrunePlanRefuses(t *testing.T) {
	m := release.Manifest{Version: "2.0.0"}
	if _, err := prunePlan(m, []string{"1.0.0/a.tar.gz", "1.1.0/a.tar.gz"}, 1); err == nil {
		t.Fatal("pruned a bucket that does not hold the manifest's version")
	}
	if _, err := prunePlan(release.Manifest{Version: "1.1.0"}, []string{"1.1.0/a.tar.gz"}, 0); err == nil {
		t.Fatal("-keep 0 accepted")
	}
	// The manifest's version stays even when newer directories fill -keep.
	del, err := prunePlan(release.Manifest{Version: "1.0.0"}, []string{"1.0.0/a", "1.1.0/a", "1.2.0/a", "0.9.0/a"}, 2)
	if err != nil || strings.Join(del, ",") != "0.9.0/a" {
		t.Fatalf("delete = %v, %v", del, err)
	}
}

func TestPrunePlanKeepsMinUpgradeFromAndDropsOldPreReleases(t *testing.T) {
	m := release.Manifest{Version: "0.10.0", MinUpgradeFrom: "0.5.0"}
	rels := []string{"0.10.0/a", "0.9.0/a", "0.8.0/a", "0.8.0-rc.1/a", "0.7.0/a", "0.5.0/a", "0.4.0/a"}
	del, err := prunePlan(m, rels, 3)
	if err != nil || strings.Join(del, ",") != "0.4.0/a,0.7.0/a,0.8.0-rc.1/a" {
		t.Fatalf("delete = %v, %v", del, err)
	}
}

func TestPrunePlanMatchesMinUpgradeFromByVersion(t *testing.T) {
	rels := []string{"0.10.0/a", "0.9.0/a", "0.8.0/a", "0.5.0/a", "0.4.0/a"}
	for _, from := range []string{"v0.5.0", " 0.5.0 ", "0.5.0+build.1"} {
		del, err := prunePlan(release.Manifest{Version: "0.10.0", MinUpgradeFrom: from}, rels, 3)
		if err != nil || strings.Join(del, ",") != "0.4.0/a" {
			t.Fatalf("min_upgrade_from %q: delete = %v, %v", from, del, err)
		}
	}
	if del, err := prunePlan(release.Manifest{Version: "0.10.0", MinUpgradeFrom: "0.5"}, rels, 3); err == nil {
		t.Fatalf("unparsable min_upgrade_from accepted, delete = %v", del)
	}
}

// The whole command against a fake bucket: nothing is deleted unless the
// bucket serves the local latest.json.
func TestPruneBucket(t *testing.T) {
	dir, _ := testRelease(t, "1.5.0")
	local, err := os.ReadFile(filepath.Join(dir, "latest.json"))
	if err != nil {
		t.Fatal(err)
	}
	oldAttempts := attempts
	attempts = 1
	t.Cleanup(func() { attempts = oldAttempts })
	const prefix = "releases/p/"
	objects := []string{"latest.json", "latest.json.sig", "1.5.0/bastion-1.5.0-linux-amd64.tar.gz", "1.2.0/a", "1.1.0/a", "1.0.0/a",
		"images/postgres-abc.image.tar.gz", "images/postgres-abc.image.tar.gz.sig", "images/old.image.tar.gz"}
	for _, tc := range []struct {
		name     string
		manifest func(w http.ResponseWriter)
		dry      bool
		wantErr  bool
		want     string
	}{
		{"same manifest", func(w http.ResponseWriter) { w.Write(local) }, false, false, "/releases/p/1.0.0/a,/releases/p/images/old.image.tar.gz"},
		{"dry run", func(w http.ResponseWriter) { w.Write(local) }, true, false, ""},
		{"other manifest", func(w http.ResponseWriter) { w.Write(append([]byte(" "), local...)) }, false, true, ""},
		{"manifest missing", func(w http.ResponseWriter) { http.Error(w, "NoSuchKey", 404) }, false, true, ""},
		{"manifest unavailable", func(w http.ResponseWriter) { http.Error(w, "InternalError", 500) }, false, true, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var mu sync.Mutex
			var deleted []string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				defer mu.Unlock()
				switch {
				case r.Method == http.MethodGet && r.URL.Path == "/":
					fmt.Fprint(w, "<ListBucketResult><IsTruncated>false</IsTruncated>")
					for _, o := range objects {
						fmt.Fprintf(w, "<Contents><Key>%s%s</Key></Contents>", prefix, o)
					}
					fmt.Fprint(w, "</ListBucketResult>")
				case r.Method == http.MethodGet && r.URL.Path == "/"+prefix+"latest.json":
					tc.manifest(w)
				case r.Method == http.MethodDelete:
					deleted = append(deleted, r.URL.Path)
					w.WriteHeader(http.StatusNoContent)
				default:
					http.Error(w, "unexpected", 400)
				}
			}))
			defer srv.Close()
			c := &cosClient{id: "AKIDtest", key: "k", host: "b-1.cos.ap-shanghai.myqcloud.com", http: srv.Client(), now: time.Now, endpoint: srv.URL}
			err := pruneBucket(context.Background(), c, dir, prefix, 3, tc.dry)
			if (err != nil) != tc.wantErr {
				t.Fatalf("err = %v", err)
			}
			if got := strings.Join(deleted, ","); got != tc.want {
				t.Fatalf("deleted = %s", got)
			}
		})
	}
}

func TestPrunePlanRefusesURLsItCannotMatch(t *testing.T) {
	for _, u := range []string{"https://updates.reallysec.com/releases/rst-bastion/images/x.tar.gz", "/releases/rst-bastion/images/x.tar.gz", "./images/x.tar.gz", ""} {
		m := release.Manifest{Version: "1.0.0", Packages: []release.Artifact{{URL: u}}}
		if del, err := prunePlan(m, []string{"1.0.0/a", "images/x.tar.gz"}, 3); err == nil {
			t.Fatalf("url %q accepted, delete = %v", u, del)
		}
	}
}

func TestCOSListAndRemove(t *testing.T) {
	var mu sync.Mutex
	var log []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		q := r.URL.Query()
		auth := r.Header.Get("Authorization")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/":
			if q.Get("prefix") != "releases/p/" {
				http.Error(w, "prefix", 400)
				return
			}
			if q.Get("marker") == "" {
				if !strings.Contains(auth, "q-url-param-list=prefix&") {
					http.Error(w, "unsigned param", 403)
					return
				}
				fmt.Fprint(w, "<ListBucketResult><IsTruncated>true</IsTruncated><NextMarker>releases/p/1.0.0/a</NextMarker><Contents><Key>releases/p/1.0.0/a</Key></Contents></ListBucketResult>")
				return
			}
			if !strings.Contains(auth, "q-url-param-list=marker;prefix&") || q.Get("marker") != "releases/p/1.0.0/a" {
				http.Error(w, "marker", 403)
				return
			}
			fmt.Fprint(w, "<ListBucketResult><IsTruncated>false</IsTruncated><Contents><Key>releases/p/latest.json</Key></Contents></ListBucketResult>")
		case r.Method == http.MethodGet && r.URL.Path == "/releases/p/latest.json":
			fmt.Fprint(w, "{}")
		case r.Method == http.MethodDelete:
			log = append(log, r.URL.Path)
			w.WriteHeader(http.StatusNoContent)
		default:
			http.Error(w, "unexpected", 400)
		}
	}))
	defer srv.Close()
	c := &cosClient{id: "AKIDtest", key: "k", host: "b-1.cos.ap-shanghai.myqcloud.com", http: srv.Client(), now: time.Now, endpoint: srv.URL}
	ctx := context.Background()
	keys, err := c.list(ctx, "releases/p/")
	if err != nil || strings.Join(keys, ",") != "releases/p/1.0.0/a,releases/p/latest.json" {
		t.Fatalf("list = %v, %v", keys, err)
	}
	if b, err := c.get(ctx, "releases/p/latest.json"); err != nil || string(b) != "{}" {
		t.Fatalf("get = %q, %v", b, err)
	}
	if err := c.remove(ctx, "releases/p/1.0.0/a"); err != nil || len(log) != 1 || log[0] != "/releases/p/1.0.0/a" {
		t.Fatalf("remove = %v, %v", log, err)
	}
}
