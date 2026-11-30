// SPDX-License-Identifier: MIT OR Apache-2.0

package verify

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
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
	"pouf/internal/report"
)

func TestVerifierAuthenticatesPollsAndRunsAssertions(t *testing.T) {
	for _, mode := range []string{"success", "failure", "cancel"} {
		t.Run(mode, func(t *testing.T) {
			failCommand := mode == "failure"
			identity, _ := ec2.NewIdentity("i-0123456789abcdef0")
			signer, _, err := Key()
			if err != nil {
				t.Fatal(err)
			}
			hostKey, _, err := Key()
			if err != nil {
				t.Fatal(err)
			}
			listener, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			timeout := 5 * time.Second
			if mode == "cancel" {
				timeout = 1500 * time.Millisecond
			}
			ctx, cancel := context.WithTimeout(context.Background(), timeout)
			defer cancel()
			var workers sync.WaitGroup
			serverDone := make(chan struct{})
			go func() {
				defer close(serverDone)
				conn, err := listener.Accept()
				if err != nil {
					return
				}
				config := &ssh.ServerConfig{PublicKeyCallback: func(meta ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
					if meta.User() != "debian" || string(key.Marshal()) != string(signer.PublicKey().Marshal()) {
						return nil, fmt.Errorf("wrong authentication")
					}
					return nil, nil
				}}
				config.AddHostKey(hostKey)
				server, channels, requests, err := ssh.NewServerConn(conn, config)
				if err != nil {
					conn.Close()
					return
				}
				defer server.Close()
				stop := context.AfterFunc(ctx, func() { server.Close() })
				defer stop()
				go ssh.DiscardRequests(requests)
				var probes atomic.Int32
				for channel := range channels {
					if channel.ChannelType() != "session" {
						channel.Reject(ssh.UnknownChannelType, "session only")
						continue
					}
					ch, requests, err := channel.Accept()
					if err != nil {
						return
					}
					workers.Add(1)
					go func() {
						defer workers.Done()
						defer ch.Close()
						for req := range requests {
							if req.Type != "exec" {
								req.Reply(false, nil)
								continue
							}
							var exec struct{ Command string }
							if err := ssh.Unmarshal(req.Payload, &exec); err != nil {
								return
							}
							req.Reply(true, nil)
							exit := uint32(0)
							if strings.Contains(exec.Command, "python3 -c") {
								// Sessions are issued sequentially by the verifier.
								completed := probes.Add(1) > 1 && mode != "cancel"
								evidence := Evidence{Complete: completed, Datasource: "DataSourceEc2Local", InstanceID: identity.InstanceID, Manufacturer: identity.Manufacturer, UUID: identity.UUID}
								data, _ := json.Marshal(evidence)
								ch.Write(data)
							} else {
								ch.Write([]byte("workload output\n"))
								if failCommand {
									exit = 7
								}
							}
							ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{exit}))
							return
						}
					}()
				}
				workers.Wait()
			}()
			dir := t.TempDir()
			var observed []string
			var hookOutput string
			result, verifyErr := Verify(ctx, Options{
				User: "debian", Signer: signer, Identity: identity, InstanceID: identity.InstanceID, Directory: dir, Commands: []string{"test application"},
				OnAssertion: func(index int, done bool) { observed = append(observed, fmt.Sprintf("%d:%t", index, done)) },
				OnAuthenticated: func(_ context.Context, client *ssh.Client) {
					session, err := client.NewSession()
					if err != nil {
						hookOutput = err.Error()
						return
					}
					defer session.Close()
					output, _ := session.CombinedOutput("diagnostic")
					hookOutput = string(output)
				},
				Dial: func(ctx context.Context) (net.Conn, error) {
					return (&net.Dialer{}).DialContext(ctx, "tcp", listener.Addr().String())
				},
			})
			cancel()
			<-serverDone
			if hookOutput != "workload output\n" {
				t.Fatalf("authenticated hook output: %q", hookOutput)
			}
			if mode == "cancel" {
				if len(observed) != 0 {
					t.Fatalf("assertion observer ran before provisioning completed: %v", observed)
				}
				if !errors.Is(verifyErr, context.DeadlineExceeded) {
					t.Fatalf("cancellation: %v", verifyErr)
				}
				for _, check := range result.Checks {
					if check.Required && check.Status == report.Inconclusive {
						return
					}
				}
				t.Fatal("cancellation did not preserve an inconclusive check")
			}
			if len(observed) != 2 || observed[0] != "0:false" || observed[1] != "0:true" {
				t.Fatalf("assertion observer ordering: %v", observed)
			}
			if failCommand && verifyErr == nil || !failCommand && verifyErr != nil {
				t.Fatalf("result: %+v error: %v", result, verifyErr)
			}
			if result.HostKeyFingerprint != ssh.FingerprintSHA256(hostKey.PublicKey()) {
				t.Fatal("host key fingerprint mismatch")
			}
			if result.Evidence == nil || !result.Evidence.Complete {
				t.Fatal("did not wait for completion")
			}
			if _, err := os.Stat(filepath.Join(dir, "guest-evidence.json")); err != nil {
				t.Fatal(err)
			}
			status := report.Passed
			if failCommand {
				status = report.Failed
			}
			for _, check := range result.Checks {
				if check.Name == "workload-1" {
					if check.Status != status {
						t.Fatal(check)
					}
					return
				}
			}
			t.Fatal("workload assertion missing")
		})
	}
}
