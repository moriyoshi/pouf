// SPDX-License-Identifier: MIT OR Apache-2.0

package gce

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Control is a host-only HTTP endpoint on a filesystem-protected Unix socket.
// It is never registered on the guest metadata listener.
type Control struct {
	path    string
	server  *http.Server
	cancel  context.CancelFunc
	done    chan struct{}
	workers sync.WaitGroup
	once    sync.Once
	stop    func() bool
}

type UpdateResult struct {
	Changed bool `json:"changed"`
	Status
}

func NewControl(parent context.Context, path string, service *Service, audit io.Writer) (*Control, error) {
	absolute, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	info, err := os.Stat(filepath.Dir(absolute))
	if err != nil {
		return nil, err
	}
	if !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return nil, errors.New("metadata control socket requires a private parent directory (0700)")
	}
	if _, err := os.Lstat(absolute); !os.IsNotExist(err) {
		return nil, errors.New("metadata control socket destination must not exist")
	}
	listener, err := net.Listen("unix", absolute)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(absolute, 0600); err != nil {
		listener.Close()
		return nil, err
	}
	ctx, cancel := context.WithCancel(parent)
	c := &Control{path: absolute, cancel: cancel, done: make(chan struct{})}
	if audit == nil {
		audit = io.Discard
	}
	var auditMu sync.Mutex
	encoder := json.NewEncoder(audit)
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		switch {
		case r.Method == "GET" && r.URL.Path == "/status":
			_ = json.NewEncoder(w).Encode(service.Status())
		case r.Method == "POST" && r.URL.Path == "/update":
			if r.Header.Get("Content-Type") != "application/json" {
				http.Error(w, "Content-Type must be application/json", 415)
				return
			}
			r.Body = http.MaxBytesReader(w, r.Body, MaxUpdateBytes)
			u, err := DecodeUpdate(r.Body)
			if err != nil {
				http.Error(w, err.Error(), 400)
				return
			}
			changed, err := service.Apply(u)
			if err != nil {
				http.Error(w, err.Error(), 400)
				return
			}
			result := UpdateResult{Changed: changed, Status: service.Status()}
			auditMu.Lock()
			// Record acknowledgements, never metadata names, values or input paths.
			_ = encoder.Encode(struct {
				Time    time.Time `json:"time"`
				Changed bool      `json:"changed"`
				Updates uint64    `json:"updates"`
			}{time.Now().UTC(), changed, result.Updates})
			auditMu.Unlock()
			_ = json.NewEncoder(w).Encode(result)
		default:
			http.NotFound(w, r)
		}
	})
	c.server = &http.Server{
		Handler: handler, BaseContext: func(net.Listener) context.Context { return ctx },
		ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 5 * time.Second, WriteTimeout: 5 * time.Second, IdleTimeout: 5 * time.Second, MaxHeaderBytes: 8192,
		ConnState: func(_ net.Conn, state http.ConnState) {
			switch state {
			case http.StateNew:
				c.workers.Add(1)
			case http.StateClosed, http.StateHijacked:
				c.workers.Done()
			}
		},
	}
	go func() { defer close(c.done); _ = c.server.Serve(listener) }()
	c.stop = context.AfterFunc(parent, c.closeResources)
	return c, nil
}
func (c *Control) Path() string    { return c.path }
func (c *Control) closeResources() { c.once.Do(func() { c.cancel(); _ = c.server.Close() }) }
func (c *Control) Close() error {
	c.closeResources()
	if c.stop != nil {
		c.stop()
	}
	<-c.done
	c.workers.Wait()
	return nil
}

func controlRequest(ctx context.Context, path, method, endpoint string, body []byte, out any) error {
	transport := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", path)
	}}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 10 * time.Second}
	req, err := http.NewRequestWithContext(ctx, method, "http://pouf-metadata"+endpoint, bytes.NewReader(body))
	if err != nil {
		return err
	}
	if method == "POST" {
		req.Header.Set("Content-Type", "application/json")
	}
	response, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("metadata control: %w", err)
	}
	defer response.Body.Close()
	if response.StatusCode != 200 {
		message, _ := io.ReadAll(io.LimitReader(response.Body, 1024))
		return fmt.Errorf("metadata control returned %d: %s", response.StatusCode, bytes.TrimSpace(message))
	}
	return json.NewDecoder(io.LimitReader(response.Body, 4096)).Decode(out)
}
func SendUpdate(ctx context.Context, path string, update Update) (UpdateResult, error) {
	var result UpdateResult
	if err := validateUpdate(update); err != nil {
		return result, err
	}
	data, err := json.Marshal(update)
	if err != nil {
		return result, err
	}
	if len(data) > MaxUpdateBytes {
		return result, errors.New("encoded metadata update exceeds 1 MiB")
	}
	err = controlRequest(ctx, path, "POST", "/update", data, &result)
	return result, err
}
func ControlStatus(ctx context.Context, path string) (Status, error) {
	var result Status
	err := controlRequest(ctx, path, "GET", "/status", nil, &result)
	return result, err
}
