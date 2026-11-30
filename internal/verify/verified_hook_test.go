// SPDX-License-Identifier: MIT OR Apache-2.0

package verify

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"pouf/internal/provider/ec2"
	"pouf/internal/report"
)

// serveHookSSH serves one verifier connection: the cloud-init probe reports
// completion on its second call and every other command prints "out:<cmd>".
func serveHookSSH(t *testing.T, ctx context.Context, listener net.Listener, signer, hostKey ssh.Signer, identity *ec2.Identity) {
	t.Helper()
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		config := &ssh.ServerConfig{PublicKeyCallback: func(meta ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if string(key.Marshal()) != string(signer.PublicKey().Marshal()) {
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
		var wg sync.WaitGroup
		for channel := range channels {
			ch, reqs, err := channel.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer ch.Close()
				for req := range reqs {
					if req.Type != "exec" {
						req.Reply(false, nil)
						continue
					}
					var exec struct{ Command string }
					if ssh.Unmarshal(req.Payload, &exec) != nil {
						return
					}
					req.Reply(true, nil)
					exit := uint32(0)
					switch {
					case strings.Contains(exec.Command, "python3 -c"):
						evidence := Evidence{Complete: probes.Add(1) > 1, Datasource: "DataSourceEc2Local", InstanceID: identity.InstanceID, Manufacturer: identity.Manufacturer, UUID: identity.UUID}
						data, _ := json.Marshal(evidence)
						ch.Write(data)
					case exec.Command == "exit3":
						ch.Stderr().Write([]byte("bad"))
						exit = 3
					default:
						ch.Write([]byte("out:" + exec.Command))
					}
					ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{exit}))
					return
				}
			}()
		}
		wg.Wait()
	}()
}

func TestOnVerifiedRunsAfterAssertionsAndRecordsOutcome(t *testing.T) {
	for _, mode := range []string{"success", "error", "cancel"} {
		t.Run(mode, func(t *testing.T) {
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
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			serveHookSSH(t, ctx, listener, signer, hostKey, identity)

			var order []string
			var exec, failing ExecResult
			opts := Options{
				User: "debian", Signer: signer, Identity: identity, InstanceID: identity.InstanceID, Directory: t.TempDir(),
				Commands:        []string{"assertion"},
				OnAssertion:     func(index int, done bool) { order = append(order, fmt.Sprintf("assert:%t", done)) },
				OnVerifiedCheck: "held-session",
				Dial: func(ctx context.Context) (net.Conn, error) {
					return (&net.Dialer{}).DialContext(ctx, "tcp", listener.Addr().String())
				},
			}
			opts.OnVerified = func(ctx context.Context, client *ssh.Client) error {
				order = append(order, "hold")
				exec = Exec(ctx, client, "hello")
				failing = Exec(ctx, client, "exit3")
				switch mode {
				case "error":
					return errors.New("scenario assertion failed")
				case "cancel":
					cancel()
					return ctx.Err()
				}
				return nil
			}
			result, verifyErr := Verify(ctx, opts)
			if got := strings.Join(order, ","); got != "assert:false,assert:true,hold" {
				t.Fatalf("order %s", got)
			}
			if string(exec.Stdout) != "out:hello" || exec.ExitStatus != 0 || exec.Err != nil {
				t.Fatalf("exec %+v", exec)
			}
			if failing.ExitStatus != 3 || string(failing.Stderr) != "bad" || failing.Err == nil {
				t.Fatalf("failing exec %+v", failing)
			}
			var held *report.Check
			for i := range result.Checks {
				if result.Checks[i].Name == "held-session" {
					held = &result.Checks[i]
				}
			}
			if held == nil || !held.Required {
				t.Fatalf("held-session check missing: %+v", result.Checks)
			}
			switch mode {
			case "success":
				if verifyErr != nil || held.Status != report.Passed {
					t.Fatalf("success: %v %+v", verifyErr, held)
				}
			case "error":
				if verifyErr == nil || held.Status != report.Failed || !strings.Contains(held.Detail, "scenario assertion failed") {
					t.Fatalf("error: %v %+v", verifyErr, held)
				}
			case "cancel":
				if !errors.Is(verifyErr, context.Canceled) || held.Status != report.Inconclusive {
					t.Fatalf("cancel: %v %+v", verifyErr, held)
				}
			}
		})
	}
}
