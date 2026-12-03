// SPDX-License-Identifier: GPL-2.0

package feed

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"
)

// DefaultTimeout is the fetch timeout when Fetcher.Timeout is zero or less.
const DefaultTimeout = 60 * time.Second

// DefaultUserAgent is the User-Agent header when Fetcher.UserAgent is empty.
const DefaultUserAgent = "serpent-wrt-feed"

const maxRedirects = 10

// Fetch errors.
var (
	ErrInsecureURL = errors.New("feed URL is not HTTPS")
	ErrTooLarge    = errors.New("feed body is larger than the limit")
	ErrChecksum    = errors.New("feed body does not match the SHA-256 pin")
)

// Validators are the HTTP cache validators of the last good body.
type Validators struct {
	ETag         string
	LastModified string
}

// FetchResult is the output of Fetch.
type FetchResult struct {
	// Body is the feed body. It is nil when NotModified is true.
	Body []byte
	// NotModified is true when the server sent 304 Not Modified.
	NotModified bool
	// Validators are the validators to send with the next fetch.
	Validators Validators
}

// Fetcher gets feed bodies over HTTPS. The zero value is ready to use.
type Fetcher struct {
	// Client sends the requests. Nil means a client with the system CA
	// pool. Fetch uses a copy and replaces its CheckRedirect, so that a
	// redirect cannot leave HTTPS.
	Client *http.Client
	// Timeout limits one fetch. Zero or less means DefaultTimeout.
	Timeout time.Duration
	// AllowHTTP accepts http:// URLs. Use it only in tests.
	AllowHTTP bool
	// UserAgent is the User-Agent header. Empty means DefaultUserAgent.
	UserAgent string
}

var defaultClient = &http.Client{}

// Fetch gets the body of src. It sends If-None-Match and If-Modified-Since
// when prev has validators. It aborts when the body is larger than
// src.MaxBytes, and it checks the src.SHA256 pin when the pin is set.
func (f *Fetcher) Fetch(ctx context.Context, src Source, prev Validators) (FetchResult, error) {
	u, err := url.Parse(src.URL)
	if err != nil {
		return FetchResult{}, fmt.Errorf("feed %s: url: %w", src.Name, err)
	}
	if err := f.checkScheme(u); err != nil {
		return FetchResult{}, fmt.Errorf("feed %s: %w", src.Name, err)
	}
	var pin []byte
	if src.SHA256 != "" {
		if pin, err = decodePin(src.SHA256); err != nil {
			return FetchResult{}, fmt.Errorf("feed %s: %w", src.Name, err)
		}
	}

	timeout := f.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return FetchResult{}, fmt.Errorf("feed %s: %w", src.Name, err)
	}
	ua := f.UserAgent
	if ua == "" {
		ua = DefaultUserAgent
	}
	req.Header.Set("User-Agent", ua)
	if prev.ETag != "" {
		req.Header.Set("If-None-Match", prev.ETag)
	}
	if prev.LastModified != "" {
		req.Header.Set("If-Modified-Since", prev.LastModified)
	}

	base := f.Client
	if base == nil {
		base = defaultClient
	}
	client := *base
	client.CheckRedirect = f.checkRedirect

	resp, err := client.Do(req)
	if err != nil {
		return FetchResult{}, fmt.Errorf("feed %s: %w", src.Name, err)
	}
	defer func() { _ = resp.Body.Close() }()

	next := Validators{ETag: resp.Header.Get("ETag"), LastModified: resp.Header.Get("Last-Modified")}
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusNotModified:
		if next.ETag == "" {
			next.ETag = prev.ETag
		}
		if next.LastModified == "" {
			next.LastModified = prev.LastModified
		}
		return FetchResult{NotModified: true, Validators: next}, nil
	default:
		return FetchResult{}, fmt.Errorf("feed %s: HTTP status %s", src.Name, resp.Status)
	}

	limit := src.maxBytes()
	if resp.ContentLength > limit {
		return FetchResult{}, fmt.Errorf("feed %s: %w: %d bytes, limit %d", src.Name, ErrTooLarge, resp.ContentLength, limit)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return FetchResult{}, fmt.Errorf("feed %s: read body: %w", src.Name, err)
	}
	if int64(len(body)) > limit {
		return FetchResult{}, fmt.Errorf("feed %s: %w: limit %d", src.Name, ErrTooLarge, limit)
	}
	if pin != nil {
		sum := sha256.Sum256(body)
		if !bytes.Equal(sum[:], pin) {
			return FetchResult{}, fmt.Errorf("feed %s: %w", src.Name, ErrChecksum)
		}
	}
	return FetchResult{Body: body, Validators: next}, nil
}

func (f *Fetcher) checkScheme(u *url.URL) error {
	if u.Scheme == "https" || (f.AllowHTTP && u.Scheme == "http") {
		return nil
	}
	return fmt.Errorf("%w: %s", ErrInsecureURL, u.Redacted())
}

func (f *Fetcher) checkRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= maxRedirects {
		return fmt.Errorf("stopped after %d redirects", maxRedirects)
	}
	return f.checkScheme(req.URL)
}
