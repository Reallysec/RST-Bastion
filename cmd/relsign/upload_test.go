// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package main

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"next-terminal/server/release"
)

func TestUploadPlanPutsManifestLast(t *testing.T) {
	dir := t.TempDir()
	for _, f := range []string{"latest.json", "latest.json.sig", "1.2.0/a.tar.gz", "1.2.0/a.tar.gz.sig", "images/pg.image.tar.gz"} {
		p := filepath.Join(dir, filepath.FromSlash(f))
		os.MkdirAll(filepath.Dir(p), 0o755)
		os.WriteFile(p, []byte(f), 0o644)
	}
	plan, err := uploadPlan(dir)
	if err != nil {
		t.Fatal(err)
	}
	want := "1.2.0/a.tar.gz,1.2.0/a.tar.gz.sig,images/pg.image.tar.gz,latest.json.sig,latest.json"
	if got := strings.Join(plan, ","); got != want {
		t.Fatalf("plan = %s", got)
	}
	os.Remove(filepath.Join(dir, "latest.json.sig"))
	if _, err := uploadPlan(dir); err == nil {
		t.Fatal("plan without latest.json.sig accepted")
	}
}

func TestCOSClientRequests(t *testing.T) {
	var mu sync.Mutex
	var log []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		auth := r.Header.Get("Authorization")
		if !strings.HasPrefix(auth, "q-sign-algorithm=sha1&q-ak=AKIDtest&q-sign-time=") || !strings.Contains(auth, "&q-header-list=host&") || r.Host != "b-1.cos.ap-shanghai.myqcloud.com" {
			http.Error(w, "bad auth "+auth+" host "+r.Host, http.StatusForbidden)
			return
		}
		switch r.Method {
		case http.MethodHead:
			if r.URL.Path == "/releases/images/pg.image.tar.gz" {
				w.Header().Set("x-cos-meta-sha256", "abc")
				return
			}
			http.NotFound(w, r)
		case http.MethodPut:
			b, _ := io.ReadAll(r.Body)
			log = append(log, r.URL.Path+" "+r.Header.Get("Content-Type")+" cache="+r.Header.Get("Cache-Control")+" sha="+r.Header.Get("x-cos-meta-sha256")+" sig="+r.Header.Get(release.SigHeader)+" "+string(b))
		}
	}))
	defer srv.Close()
	c := &cosClient{id: "AKIDtest", key: "k", host: "b-1.cos.ap-shanghai.myqcloud.com", http: srv.Client(), now: time.Now, endpoint: srv.URL}
	ctx := context.Background()
	if sum, ok, err := c.head(ctx, "releases/images/pg.image.tar.gz"); err != nil || !ok || sum != "abc" {
		t.Fatalf("head existing = %q %v %v", sum, ok, err)
	}
	if _, ok, err := c.head(ctx, "releases/images/new.image.tar.gz"); err != nil || ok {
		t.Fatalf("head missing = %v %v", ok, err)
	}
	f := filepath.Join(t.TempDir(), "latest.json")
	os.WriteFile(f, []byte(`{"v":1}`), 0o644)
	if err := c.put(ctx, "releases/latest.json", f, 7, "deadbeef", http.Header{release.SigHeader: {"c2ln"}}); err != nil {
		t.Fatal(err)
	}
	if len(log) != 1 || log[0] != `/releases/latest.json application/json cache=no-cache sha=deadbeef sig=c2ln {"v":1}` {
		t.Fatalf("put = %v", log)
	}
}

// Signature determinism and sensitivity (the scheme itself is checked
// against the live bucket when publishing).
func TestCOSSignature(t *testing.T) {
	a := cosSignature("secret", "1;2", "put", "/releases/latest.json", "", "b.cos.ap-shanghai.myqcloud.com")
	if len(a) != 40 || a != cosSignature("secret", "1;2", "put", "/releases/latest.json", "", "b.cos.ap-shanghai.myqcloud.com") {
		t.Fatalf("signature %q", a)
	}
	for _, b := range []string{
		cosSignature("secret2", "1;2", "put", "/releases/latest.json", "", "b.cos.ap-shanghai.myqcloud.com"),
		cosSignature("secret", "1;3", "put", "/releases/latest.json", "", "b.cos.ap-shanghai.myqcloud.com"),
		cosSignature("secret", "1;2", "head", "/releases/latest.json", "", "b.cos.ap-shanghai.myqcloud.com"),
		cosSignature("secret", "1;2", "put", "/releases/x.json", "", "b.cos.ap-shanghai.myqcloud.com"),
	} {
		if b == a {
			t.Fatal("signature ignores an input")
		}
	}
}

func TestCOSParamsAreSigned(t *testing.T) {
	params, list := cosParams(url.Values{"uploadId": {"a b"}, "partNumber": {"2"}})
	if params != "partnumber=2&uploadid=a+b" || list != "partnumber;uploadid" {
		t.Fatalf("params %q list %q", params, list)
	}
	a := cosSignature("k", "1;2", "put", "/x", params, "h")
	b := cosSignature("k", "1;2", "put", "/x", "partnumber=3&uploadid=a+b", "h")
	if a == b {
		t.Fatal("signature ignores parameters")
	}
	if q := cosQuery(url.Values{"uploads": {""}}); q != "uploads" {
		t.Fatalf("bare param %q", q)
	}
}

func TestMultipartUploadRetriesSlowParts(t *testing.T) {
	oldPart, oldAttempts := partSize, attempts
	partSize, attempts = 4, 3
	defer func() { partSize, attempts = oldPart, oldAttempts }()

	var mu sync.Mutex
	parts := map[string]string{}
	failedOnce := false
	var completed, meta string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		q := r.URL.Query()
		auth := r.Header.Get("Authorization")
		switch {
		case r.Method == http.MethodPost && q.Has("uploads"):
			if !strings.Contains(auth, "q-url-param-list=uploads&") {
				http.Error(w, "unsigned param", 403)
				return
			}
			meta = r.Header.Get("x-cos-meta-sha256")
			io.WriteString(w, "<InitiateMultipartUploadResult><UploadId>up 1</UploadId></InitiateMultipartUploadResult>")
		case r.Method == http.MethodPut && q.Get("uploadId") == "up 1":
			if !strings.Contains(auth, "q-url-param-list=partnumber;uploadid&") {
				http.Error(w, "unsigned params", 403)
				return
			}
			if q.Get("partNumber") == "2" && !failedOnce {
				failedOnce = true
				http.Error(w, "<Error><Code>UserNetworkTooSlow</Code></Error>", 400)
				return
			}
			b, _ := io.ReadAll(r.Body)
			parts[q.Get("partNumber")] = string(b)
			w.Header().Set("ETag", `"etag-`+q.Get("partNumber")+`"`)
		case r.Method == http.MethodPost && q.Get("uploadId") == "up 1":
			b, _ := io.ReadAll(r.Body)
			completed = string(b)
		default:
			http.Error(w, "unexpected "+r.Method+" "+r.URL.String(), 400)
		}
	}))
	defer srv.Close()
	c := &cosClient{id: "AKIDtest", key: "k", host: "b-1.cos.ap-shanghai.myqcloud.com", http: srv.Client(), now: time.Now, endpoint: srv.URL}
	f := filepath.Join(t.TempDir(), "img.tar.gz")
	os.WriteFile(f, []byte("0123456789"), 0o644) // parts: 0123 4567 89
	if err := c.put(context.Background(), "releases/images/img.tar.gz", f, 10, "cafe", nil); err != nil {
		t.Fatal(err)
	}
	if !failedOnce || parts["1"]+parts["2"]+parts["3"] != "0123456789" || meta != "cafe" {
		t.Fatalf("parts %v failedOnce %v meta %q", parts, failedOnce, meta)
	}
	if !strings.Contains(completed, "<PartNumber>3</PartNumber><ETag>&#34;etag-3&#34;</ETag>") {
		t.Fatalf("complete body %s", completed)
	}
}
