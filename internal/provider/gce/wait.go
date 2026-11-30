// SPDX-License-Identifier: MIT OR Apache-2.0

package gce

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

type queryOptions struct {
	recursive bool
	alt       string
	wait      bool
	lastETag  string
	timeout   time.Duration
}

func parseQuery(q url.Values) (queryOptions, error) {
	opts := queryOptions{timeout: MaxWait, lastETag: q.Get("last_etag"), alt: q.Get("alt")}
	for _, entry := range []struct {
		name string
		dest *bool
	}{{"recursive", &opts.recursive}, {"wait_for_change", &opts.wait}} {
		if values, ok := q[entry.name]; ok {
			if len(values) != 1 {
				return opts, errors.New("duplicate boolean query parameter")
			}
			value, err := strconv.ParseBool(values[0])
			if err != nil {
				return opts, errors.New("invalid boolean query parameter")
			}
			*entry.dest = value
		}
	}
	if opts.alt != "" && opts.alt != "text" && opts.alt != "json" {
		return opts, errors.New("alt must be text or json")
	}
	if values, ok := q["timeout_sec"]; ok {
		if len(values) != 1 {
			return opts, errors.New("duplicate timeout parameter")
		}
		n, err := strconv.ParseUint(values[0], 10, 32)
		if err != nil {
			return opts, errors.New("timeout_sec must be a nonnegative integer")
		}
		opts.timeout = time.Duration(n) * time.Second
		if opts.timeout > MaxWait {
			opts.timeout = MaxWait
		}
	}
	if len(q["last_etag"]) > 1 || len(q["alt"]) > 1 {
		return opts, errors.New("duplicate metadata query parameter")
	}
	return opts, nil
}

type view struct {
	body                       []byte
	etag, contentType          string
	found, isDirectory, closed bool
	changed                    <-chan struct{}
}

func render(value any, opts queryOptions) ([]byte, string) {
	asJSON := opts.alt == "json" || (opts.recursive && isDirectory(value) && opts.alt != "text")
	if _, ok := value.([]string); ok && opts.alt != "text" {
		asJSON = true
	}
	if asJSON {
		body, _ := json.Marshal(jsonValue(value))
		return body, "application/json"
	}
	if opts.recursive && isDirectory(value) {
		var lines []string
		textValues(value, "", &lines)
		return []byte(strings.Join(lines, "\n")), "text/plain"
	}
	if isDirectory(value) {
		body := strings.Join(list(value), "\n")
		if body != "" {
			body += "\n"
		}
		return []byte(body), "text/plain"
	}
	return []byte(scalarText(value)), "text/plain"
}
func (s *Service) read(path string, opts queryOptions) view {
	s.mu.RLock()
	defer s.mu.RUnlock()
	v := view{closed: s.closed, changed: s.changed}
	value, ok := lookup(s.root, path)
	v.found = ok
	if !ok {
		return v
	}
	v.isDirectory = isDirectory(value)
	v.body, v.contentType = render(value, opts)
	sum := sha256.Sum256(v.body)
	v.etag = hex.EncodeToString(sum[:])
	return v
}

func (s *Service) serveValue(w http.ResponseWriter, r *http.Request, path string, opts queryOptions) {
	v := s.read(path, opts)
	if v.closed {
		http.Error(w, "metadata service closed", 503)
		return
	}
	if !v.found {
		http.NotFound(w, r)
		return
	}
	if opts.wait && v.isDirectory && !opts.recursive {
		http.Error(w, "directory waits require recursive=true", 400)
		return
	}
	if opts.wait {
		s.mu.Lock()
		if s.waiters >= MaxWaiters {
			s.mu.Unlock()
			w.Header().Set("Retry-After", "1")
			http.Error(w, "too many metadata waiters", 503)
			return
		}
		s.waiters++
		s.mu.Unlock()
		defer func() { s.mu.Lock(); s.waiters--; s.mu.Unlock() }()
		// Extend this response's write deadline beyond the bounded long poll.
		// Other metadata requests retain the HTTP server's normal deadline.
		_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(opts.timeout + 5*time.Second))
		baseline := opts.lastETag
		if baseline == "" {
			baseline = v.etag
		}
		timer := time.NewTimer(opts.timeout)
		defer timer.Stop()
		for v.etag == baseline {
			select {
			case <-r.Context().Done():
				http.Error(w, "metadata wait canceled", 503)
				return
			case <-timer.C:
				v = s.read(path, opts)
				goto respond
			case <-v.changed:
				v = s.read(path, opts)
				if v.closed || !v.found {
					goto respond
				}
			}
		}
	}
respond:
	if v.closed {
		http.Error(w, "metadata service closed", 503)
		return
	}
	if !v.found {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", v.contentType)
	w.Header().Set("ETag", v.etag)
	_, _ = w.Write(v.body)
}
