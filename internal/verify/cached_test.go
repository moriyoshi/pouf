// SPDX-License-Identifier: MIT OR Apache-2.0

package verify

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"pouf/internal/provider/ec2"
	"pouf/internal/provider/gce"
	"pouf/internal/report"
)

func TestCachedImageKeyRotationAndDiagnosis(t *testing.T) {
	cases := []struct{ profile, mode string }{}
	for _, profile := range []string{"ec2", "gce"} {
		for _, mode := range []string{"stale", "upper-hardware", "initializing", "stale-status", "wrong-hardware", "fresh-key"} {
			cases = append(cases, struct{ profile, mode string }{profile, mode})
		}
	}
	cases = append(cases, struct{ profile, mode string }{"gce", "wrong-product"})
	for _, tc := range cases {
		t.Run(tc.profile+"/"+tc.mode, func(t *testing.T) {
			mode := tc.mode
			t.Parallel()
			ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
			defer cancel()
			fresh, _, _ := Key()
			old, _, _ := Key()
			host, _, _ := Key()
			identity, _ := ec2.NewIdentity("i-00000000000000002")
			previousID, datasource := "i-00000000000000001", "DataSourceEc2Local"
			if tc.profile == "gce" {
				identity, _ = gce.NewIdentity("2")
				previousID, datasource = "1", "DataSourceGCE"
			}
			var allowFresh atomic.Bool
			var workloads, poweroffs atomic.Int32
			if mode == "fresh-key" {
				allowFresh.Store(true)
			}
			listener, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			stop := context.AfterFunc(ctx, func() { listener.Close() })
			defer stop()
			var workers sync.WaitGroup
			serverDone := make(chan struct{})
			go func() {
				defer close(serverDone)
				defer workers.Wait()
				for {
					conn, err := listener.Accept()
					if err != nil {
						return
					}
					workers.Add(1)
					go func() {
						defer workers.Done()
						defer conn.Close()
						stop := context.AfterFunc(ctx, func() { conn.Close() })
						defer stop()
						cfg := &ssh.ServerConfig{PublicKeyCallback: func(_ ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
							label := ""
							switch string(key.Marshal()) {
							case string(old.PublicKey().Marshal()):
								label = "old"
							case string(fresh.PublicKey().Marshal()):
								if allowFresh.Load() {
									label = "fresh"
								}
							}
							if label == "" {
								return nil, errors.New("key rejected")
							}
							return &ssh.Permissions{Extensions: map[string]string{"key": label}}, nil
						}}
						cfg.AddHostKey(host)
						server, channels, requests, err := ssh.NewServerConn(conn, cfg)
						if err != nil {
							return
						}
						defer server.Close()
						go ssh.DiscardRequests(requests)
						for channel := range channels {
							ch, requests, err := channel.Accept()
							if err != nil {
								return
							}
							for req := range requests {
								if req.Type != "exec" {
									req.Reply(false, nil)
									continue
								}
								var exec struct{ Command string }
								if ssh.Unmarshal(req.Payload, &exec) != nil {
									ch.Close()
									return
								}
								req.Reply(true, nil)
								switch {
								case strings.Contains(exec.Command, "python3 -c"):
									e := Evidence{Complete: true, CurrentBoot: true, BootID: "00000000-0000-4000-8000-000000000002", Datasource: datasource, InstanceID: identity.InstanceID, Manufacturer: identity.Manufacturer, Product: identity.Product, UUID: identity.UUID}
									if server.Permissions.Extensions["key"] == "old" {
										e.InstanceID = previousID
										switch mode {
										case "initializing":
											e.Complete = false
											allowFresh.Store(true)
										case "stale-status":
											e.CurrentBoot = false
										case "wrong-hardware":
											e.UUID = "previous-hardware"
										case "upper-hardware":
											e.UUID = strings.ToUpper(e.UUID)
										case "wrong-product":
											e.Product = "unexpected-product"
										}
									}
									data, _ := json.Marshal(e)
									ch.Write(data)
								case strings.Contains(exec.Command, "/sbin/poweroff"):
									poweroffs.Add(1)
								default:
									workloads.Add(1)
								}
								ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{0}))
								ch.Close()
								break
							}
						}
					}()
				}
			}()
			dir := t.TempDir()
			result, err := Verify(ctx, Options{
				Poweroff: true, PreviousSigner: old, PreviousInstanceID: previousID,
				User: "debian", Signer: fresh, Identity: identity, InstanceID: identity.InstanceID, Directory: dir, Commands: []string{"check workload"},
				Dial: func(ctx context.Context) (net.Conn, error) {
					return (&net.Dialer{}).DialContext(ctx, "tcp", listener.Addr().String())
				},
			})
			cancel()
			listener.Close()
			<-serverDone
			if mode == "fresh-key" || mode == "initializing" {
				if err != nil || workloads.Load() != 1 || poweroffs.Load() != 1 {
					t.Fatalf("fresh key did not pass: %v %+v", err, result)
				}
				return
			}
			if err == nil || workloads.Load() != 0 || poweroffs.Load() != 0 {
				t.Fatalf("old key used to pass verification: %v %+v", err, result)
			}
			failedCache := false
			for _, check := range result.Checks {
				if check.Name == "ssh-key-delivery" && check.Status == report.Passed {
					t.Fatal("old key accepted as new key")
				}
				if check.Name == "cached-instance-state" && check.Status == report.Failed {
					failedCache = true
				}
			}
			if failedCache != (mode == "stale" || mode == "upper-hardware") {
				t.Fatalf("incorrect stale-cache diagnosis: %+v", result)
			}
			if mode == "stale" || mode == "upper-hardware" {
				data, readErr := os.ReadFile(filepath.Join(dir, "guest-evidence.json"))
				if readErr != nil || !strings.Contains(string(data), previousID) {
					t.Fatal("stale identity evidence not retained")
				}
			} else if !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("expected inconclusive deadline: %v", err)
			}
		})
	}
}
