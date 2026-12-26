// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package main

import (
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Minimal Tencent Cloud COS XML API client for publishing releases.

type cosClient struct {
	id, key, host string
	http          *http.Client
	now           func() time.Time
	endpoint      string // tests: base URL instead of https://host
}

func (c *cosClient) url(key string) string {
	base := c.endpoint
	if base == "" {
		base = "https://" + c.host
	}
	return base + "/" + (&url.URL{Path: key}).EscapedPath()
}

// head returns the object's recorded SHA-256 (x-cos-meta-sha256; "" when
// absent) and whether it exists.
func (c *cosClient) head(ctx context.Context, key string) (string, bool, error) {
	resp, err := c.do(ctx, http.MethodHead, key, nil, nil, nil, 0)
	if err != nil {
		return "", false, err
	}
	resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
		return resp.Header.Get("x-cos-meta-sha256"), true, nil
	case http.StatusNotFound:
		return "", false, nil
	}
	return "", false, fmt.Errorf("HEAD %s: HTTP %d", key, resp.StatusCode)
}

// partSize is the multipart chunk: large files go up in parts, each retried
// on its own, because COS aborts a single slow request (UserNetworkTooSlow),
// e.g. from CI runners on another continent.
var partSize int64 = 8 << 20

// attempts per request (single PUT, each part, initiate, complete).
var attempts = 5

// objectHeaders: extra adds headers such as the manifest signature metadata
// (release.SigHeader) on latest.json.
func objectHeaders(key, sum string, extra http.Header) http.Header {
	h := http.Header{}
	for k, v := range extra {
		h[k] = v
	}
	h.Set("Content-Type", contentType(key))
	h.Set("x-cos-meta-sha256", sum)
	if name := path.Base(key); name == "latest.json" || name == "latest.json.sig" {
		h.Set("Cache-Control", "no-cache")
	}
	return h
}

// put uploads a file: one request up to partSize, multipart above.
func (c *cosClient) put(ctx context.Context, key, local string, size int64, sum string, extra http.Header) error {
	f, err := os.Open(local)
	if err != nil {
		return err
	}
	defer f.Close()
	if size <= partSize {
		return retry(ctx, "PUT "+key, func() error {
			resp, err := c.do(ctx, http.MethodPut, key, nil, objectHeaders(key, sum, extra), io.NewSectionReader(f, 0, size), size)
			return expect(resp, err)
		})
	}
	return c.multipart(ctx, key, f, size, sum, extra)
}

func (c *cosClient) multipart(ctx context.Context, key string, f *os.File, size int64, sum string, extra http.Header) error {
	var uploadID string
	err := retry(ctx, "initiate "+key, func() error {
		resp, err := c.do(ctx, http.MethodPost, key, url.Values{"uploads": {""}}, objectHeaders(key, sum, extra), nil, 0)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		if err := statusError(resp); err != nil {
			return err
		}
		var r struct {
			UploadID string `xml:"UploadId"`
		}
		if err := xml.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&r); err != nil || r.UploadID == "" {
			return fmt.Errorf("no upload id (%v)", err)
		}
		uploadID = r.UploadID
		return nil
	})
	if err != nil {
		return err
	}
	var body strings.Builder
	body.WriteString("<CompleteMultipartUpload>")
	for n, off := 1, int64(0); off < size; n, off = n+1, off+partSize {
		length := min(partSize, size-off)
		q := url.Values{"partNumber": {strconv.Itoa(n)}, "uploadId": {uploadID}}
		var etag string
		err := retry(ctx, fmt.Sprintf("part %d of %s", n, key), func() error {
			resp, err := c.do(ctx, http.MethodPut, key, q, nil, io.NewSectionReader(f, off, length), length)
			if err := expect(resp, err); err != nil {
				return err
			}
			etag = resp.Header.Get("ETag")
			return nil
		})
		if err != nil {
			c.abort(key, uploadID)
			return err
		}
		fmt.Fprintf(&body, "<Part><PartNumber>%d</PartNumber><ETag>%s</ETag></Part>", n, html.EscapeString(etag))
	}
	body.WriteString("</CompleteMultipartUpload>")
	xmlBody := body.String()
	err = retry(ctx, "complete "+key, func() error {
		h := http.Header{"Content-Type": {"application/xml"}}
		resp, err := c.do(ctx, http.MethodPost, key, url.Values{"uploadId": {uploadID}}, h, strings.NewReader(xmlBody), int64(len(xmlBody)))
		return expect(resp, err)
	})
	if err != nil {
		c.abort(key, uploadID)
	}
	return err
}

// abort discards an unfinished multipart upload (best effort).
func (c *cosClient) abort(key, uploadID string) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if resp, err := c.do(ctx, http.MethodDelete, key, url.Values{"uploadId": {uploadID}}, nil, nil, 0); err == nil {
		resp.Body.Close()
	}
}

// expect closes the response and turns a non-2xx status into an error.
func expect(resp *http.Response, err error) error {
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	return statusError(resp)
}

func statusError(resp *http.Response) error {
	if resp.StatusCode/100 == 2 {
		return nil
	}
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
	return &httpError{resp.StatusCode, strings.TrimSpace(string(b))}
}

type httpError struct {
	status int
	body   string
}

func (e *httpError) Error() string { return fmt.Sprintf("HTTP %d: %s", e.status, e.body) }

// retry runs fn up to attempts times with backoff. 4xx answers are final
// (credentials, permissions) except timeouts and COS "network too slow".
func retry(ctx context.Context, what string, fn func() error) error {
	var err error
	for i := 1; i <= attempts; i++ {
		if err = fn(); err == nil {
			return nil
		}
		var he *httpError
		if errors.As(err, &he) && he.status/100 == 4 && he.status != http.StatusRequestTimeout &&
			!strings.Contains(he.body, "UserNetworkTooSlow") && !strings.Contains(he.body, "RequestTimeout") {
			break
		}
		if i < attempts {
			fmt.Printf("retry  %s (attempt %d: %s)\n", what, i, firstLine(err.Error()))
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(time.Duration(i*i) * time.Second):
			}
		}
	}
	return fmt.Errorf("%s: %w", what, err)
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}

// do sends one signed request; body may be nil.
func (c *cosClient) do(ctx context.Context, method, key string, q url.Values, h http.Header, body io.Reader, size int64) (*http.Response, error) {
	u := c.url(key)
	if len(q) > 0 {
		u += "?" + cosQuery(q)
	}
	req, err := http.NewRequestWithContext(ctx, method, u, body)
	if err != nil {
		return nil, err
	}
	if body != nil {
		req.ContentLength = size
	}
	for k, v := range h {
		req.Header[k] = v
	}
	c.sign(req, "/"+key, q)
	return c.http.Do(req)
}

// cosQuery encodes parameters for the URL ("uploads" is sent bare).
func cosQuery(q url.Values) string {
	keys := make([]string, 0, len(q))
	for k := range q {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		if v := q.Get(k); v == "" {
			parts = append(parts, url.QueryEscape(k))
		} else {
			parts = append(parts, url.QueryEscape(k)+"="+url.QueryEscape(v))
		}
	}
	return strings.Join(parts, "&")
}

// sign adds a COS XML API v5 Authorization header (HMAC-SHA1) covering the
// Host header and the query parameters; valid for 15 minutes from now.
func (c *cosClient) sign(req *http.Request, uriPath string, q url.Values) {
	start := c.now().Unix()
	keyTime := strconv.FormatInt(start-60, 10) + ";" + strconv.FormatInt(start+900, 10)
	req.Host = c.host
	params, paramList := cosParams(q)
	sig := cosSignature(c.key, keyTime, strings.ToLower(req.Method), uriPath, params, c.host)
	req.Header.Set("Authorization", "q-sign-algorithm=sha1&q-ak="+c.id+"&q-sign-time="+keyTime+
		"&q-key-time="+keyTime+"&q-header-list=host&q-url-param-list="+paramList+"&q-signature="+sig)
}

// cosParams returns the signed parameter string (lower-case keys, sorted,
// key=value with values URL-encoded) and the q-url-param-list.
func cosParams(q url.Values) (string, string) {
	keys := make([]string, 0, len(q))
	vals := map[string]string{}
	for k := range q {
		lk := strings.ToLower(k)
		keys = append(keys, lk)
		vals[lk] = q.Get(k)
	}
	sort.Strings(keys)
	kv := make([]string, 0, len(keys))
	for _, k := range keys {
		kv = append(kv, url.QueryEscape(k)+"="+url.QueryEscape(vals[k]))
	}
	return strings.Join(kv, "&"), strings.Join(keys, ";")
}

func cosSignature(secretKey, keyTime, method, uriPath, params, host string) string {
	hm := func(k, msg string) string {
		m := hmac.New(sha1.New, []byte(k))
		m.Write([]byte(msg))
		return hex.EncodeToString(m.Sum(nil))
	}
	signKey := hm(secretKey, keyTime)
	httpString := method + "\n" + uriPath + "\n" + params + "\nhost=" + url.QueryEscape(host) + "\n"
	h := sha1.Sum([]byte(httpString))
	stringToSign := "sha1\n" + keyTime + "\n" + hex.EncodeToString(h[:]) + "\n"
	return hm(signKey, stringToSign)
}
