// SPDX-License-Identifier: MIT OR Apache-2.0

package verify

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"pouf/internal/provider/azure"
	"pouf/internal/provider/ec2"
	"pouf/internal/report"
)

// noneAuthServer is a minimal SSH server. accept decides, per zero-based
// connection index, whether the "none" method succeeds; otherwise only the
// expected public key is accepted. keyOffers counts public-key callbacks.
type noneAuthServer struct {
	addr      string
	keyOffers atomic.Int32
	conns     atomic.Int32
}

func startNoneAuthServer(t *testing.T, ctx context.Context, signer, hostKey ssh.Signer, acceptNone func(int) bool, exec func(string) (string, uint32)) *noneAuthServer {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &noneAuthServer{addr: listener.Addr().String()}
	stop := context.AfterFunc(ctx, func() { listener.Close() })
	var workers sync.WaitGroup
	t.Cleanup(func() {
		stop()
		listener.Close()
		workers.Wait()
	})
	workers.Add(1)
	go func() {
		defer workers.Done()
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			index := int(s.conns.Add(1)) - 1
			config := &ssh.ServerConfig{
				NoClientAuth: acceptNone(index),
				PublicKeyCallback: func(_ ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
					s.keyOffers.Add(1)
					if string(key.Marshal()) != string(signer.PublicKey().Marshal()) {
						return nil, fmt.Errorf("wrong key")
					}
					return nil, nil
				},
			}
			config.AddHostKey(hostKey)
			workers.Add(1)
			go func() {
				defer workers.Done()
				server, channels, requests, err := ssh.NewServerConn(conn, config)
				if err != nil {
					conn.Close()
					return
				}
				defer server.Close()
				closeOnCancel := context.AfterFunc(ctx, func() { server.Close() })
				defer closeOnCancel()
				go ssh.DiscardRequests(requests)
				for channel := range channels {
					ch, requests, err := channel.Accept()
					if err != nil {
						return
					}
					go func() {
						defer ch.Close()
						for req := range requests {
							if req.Type != "exec" {
								req.Reply(false, nil)
								continue
							}
							var payload struct{ Command string }
							if err := ssh.Unmarshal(req.Payload, &payload); err != nil {
								return
							}
							req.Reply(true, nil)
							out, status := exec(payload.Command)
							ch.Write([]byte(out))
							ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{status}))
							return
						}
					}()
				}
			}()
		}
	}()
	return s
}

func (s *noneAuthServer) dial(ctx context.Context) (net.Conn, error) {
	return (&net.Dialer{}).DialContext(ctx, "tcp", s.addr)
}

func always(v bool) func(int) bool { return func(int) bool { return v } }

func noExec(string) (string, uint32) { return "", 0 }

func TestConnectRejectsNoneAuthentication(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	signer, _, _ := Key()
	hostKey, _, _ := Key()
	server := startNoneAuthServer(t, ctx, signer, hostKey, always(true), noExec)
	client, fingerprint, err := connect(ctx, Options{User: "pouf", Signer: signer, Dial: server.dial})
	if client != nil {
		client.Close()
	}
	if !errors.Is(err, ErrKeyNotUsed) || client != nil {
		t.Fatalf("none authentication: client=%v err=%v", client != nil, err)
	}
	if fingerprint != ssh.FingerprintSHA256(hostKey.PublicKey()) {
		t.Fatalf("fingerprint %q", fingerprint)
	}
	if server.keyOffers.Load() != 0 {
		t.Fatal("test server unexpectedly saw the key")
	}

	// Negative control: the same server without "none" authenticates by key.
	keyServer := startNoneAuthServer(t, ctx, signer, hostKey, always(false), noExec)
	client, _, err = connect(ctx, Options{User: "pouf", Signer: signer, Dial: keyServer.dial})
	if err != nil {
		t.Fatalf("public-key authentication: %v", err)
	}
	client.Close()
	if keyServer.keyOffers.Load() == 0 {
		t.Fatal("public key was not offered")
	}
}

func TestVerifyFailsKeyDeliveryOnNoneAuthentication(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	signer, _, _ := Key()
	previous, _, _ := Key()
	hostKey, _, _ := Key()
	identity, _ := ec2.NewIdentity("i-0123456789abcdef0")
	var commands atomic.Int32
	server := startNoneAuthServer(t, ctx, signer, hostKey, always(true), func(string) (string, uint32) {
		commands.Add(1)
		return "{}", 0
	})
	start := time.Now()
	result, err := Verify(ctx, Options{
		User: "pouf", Signer: signer, PreviousSigner: previous, PreviousInstanceID: "i-0fedcba9876543210",
		Identity: identity, InstanceID: identity.InstanceID, Directory: t.TempDir(), Dial: server.dial,
		Commands: []string{"true"}, Reboot: true,
	})
	if !errors.Is(err, ErrKeyNotUsed) {
		t.Fatalf("error: %v", err)
	}
	if time.Since(start) > 5*time.Second {
		t.Fatal("verifier retried a deterministic authentication defect until the deadline")
	}
	if commands.Load() != 0 {
		t.Fatalf("ran %d guest commands over an unauthenticated session", commands.Load())
	}
	var delivery *report.Check
	for i := range result.Checks {
		if result.Checks[i].Status == report.Passed {
			t.Fatalf("passed check over none authentication: %+v", result.Checks[i])
		}
		if result.Checks[i].Name == "ssh-key-delivery" {
			delivery = &result.Checks[i]
		}
	}
	if delivery == nil || delivery.Status != report.Failed || !strings.Contains(delivery.Detail, "without the ephemeral public key") {
		t.Fatalf("ssh-key-delivery: %+v", result.Checks)
	}
}

func TestRebootPathsRejectNoneAuthentication(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	signer, _, _ := Key()
	hostKey, _, _ := Key()
	var commands atomic.Int32
	server := startNoneAuthServer(t, ctx, signer, hostKey, always(true), func(string) (string, uint32) {
		commands.Add(1)
		return "00000000-0000-4000-8000-000000000002\n", 0
	})
	opts := Options{User: "pouf", Signer: signer, Dial: server.dial, Directory: t.TempDir(),
		ExpectedHostKeyFingerprint: ssh.FingerprintSHA256(hostKey.PublicKey())}
	if err := requestReboot(ctx, opts); !errors.Is(err, ErrKeyNotUsed) {
		t.Fatalf("reboot request: %v", err)
	}
	start := time.Now()
	if id, err := waitFreshBoot(ctx, opts, "00000000-0000-4000-8000-000000000001"); !errors.Is(err, ErrKeyNotUsed) || id != "" {
		t.Fatalf("fresh boot: %q %v", id, err)
	}
	if time.Since(start) > 5*time.Second {
		t.Fatal("fresh-boot wait retried until the deadline")
	}
	if commands.Load() != 0 {
		t.Fatalf("ran %d guest commands over an unauthenticated session", commands.Load())
	}
}

func TestCachedDiagnosisIgnoresNoneAuthentication(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	signer, _, _ := Key()
	previous, _, _ := Key()
	hostKey, _, _ := Key()
	identity, _ := ec2.NewIdentity("i-0123456789abcdef0")
	var commands atomic.Int32
	server := startNoneAuthServer(t, ctx, previous, hostKey, always(true), func(string) (string, uint32) {
		commands.Add(1)
		return "", 0
	})
	e, fingerprint := diagnoseCachedState(ctx, Options{User: "pouf", Signer: signer, PreviousSigner: previous,
		PreviousInstanceID: "i-0fedcba9876543210", Identity: identity, InstanceID: identity.InstanceID, Dial: server.dial})
	if e != nil || fingerprint != "" || commands.Load() != 0 {
		t.Fatalf("cached diagnosis over none authentication: %+v %q commands=%d", e, fingerprint, commands.Load())
	}
}

func TestAzureNetworkReopenRejectsNoneAuthentication(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	signer, _, _ := Key()
	hostKey, _, _ := Key()
	identity, _ := azure.NewIdentity("12345678-1234-4234-8234-123456789abc")
	var probes atomic.Int32
	// The first connection authenticates by key; after the NIC cycle the
	// guest accepts "none".
	server := startNoneAuthServer(t, ctx, signer, hostKey, func(i int) bool { return i > 0 }, func(cmd string) (string, uint32) {
		if strings.HasPrefix(cmd, "python3 -c") {
			probes.Add(1)
		}
		return "", 0
	})
	opts := Options{User: "pouf", Signer: signer, Dial: server.dial, Identity: identity, InstanceID: identity.InstanceID}
	client, fingerprint, err := connect(ctx, opts)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	start := time.Now()
	err = verifyAzureNetworkReopen(ctx, client, opts, "00000000-0000-4000-8000-000000000001", fingerprint)
	if !errors.Is(err, ErrKeyNotUsed) {
		t.Fatalf("reopen: %v", err)
	}
	if time.Since(start) > 5*time.Second {
		t.Fatal("reopen retried until the deadline")
	}
	if probes.Load() != 0 {
		t.Fatal("post-reopen identity probe ran over an unauthenticated session")
	}
}
