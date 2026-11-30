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

	"pouf/internal/provider/azure"
	"pouf/internal/provider/ec2"
	"pouf/internal/provider/gce"
	"pouf/internal/report"
)

func TestRebootRequiresNewBootAndPreservesIdentity(t *testing.T) {
	type rebootCase struct {
		profile, mode  string
		startup, agent bool
	}
	cases := []rebootCase{}
	for _, profile := range []string{"ec2", "gce", "azure"} {
		for _, mode := range []string{"success", "no-reboot", "host-key-change", "stale-status", "wrong-instance", "extra-boot", "workload-failure"} {
			cases = append(cases, rebootCase{profile: profile, mode: mode})
		}
	}
	for _, mode := range []string{"success", "startup-stale", "startup-failed"} {
		cases = append(cases, rebootCase{profile: "gce", mode: mode, startup: true})
	}
	for _, mode := range []string{"success", "agent-stale", "agent-wrong-instance", "agent-cloudinit"} {
		cases = append(cases, rebootCase{profile: "gce", mode: mode, agent: true})
	}
	cases = append(cases, rebootCase{profile: "gce", mode: "success", startup: true, agent: true})
	for _, tc := range cases {
		name := tc.profile + "/" + tc.mode
		if tc.startup {
			name += "/startup"
		}
		if tc.agent {
			name += "/agent"
		}
		t.Run(name, func(t *testing.T) {
			mode := tc.mode
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			signer, _, _ := Key()
			hostKey, _, _ := Key()
			changedKey, _, _ := Key()
			identity, _ := ec2.NewIdentity("i-0123456789abcdef0")
			datasource := "DataSourceEc2Local"
			if tc.profile == "gce" {
				identity, _ = gce.NewIdentity("1234567890123456789")
				datasource = "DataSourceGCE"
			}
			if tc.profile == "azure" {
				identity, _ = azure.NewIdentity("12345678-1234-4234-8234-123456789abc")
				datasource = "DataSourceAzure [seed=/dev/sr0]"
			}
			const initialID = "00000000-0000-4000-8000-000000000001"
			const rebootID = "00000000-0000-4000-8000-000000000002"
			var rebooted atomic.Bool
			var beforeCommands, afterCommands atomic.Int32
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
						config := &ssh.ServerConfig{PublicKeyCallback: func(_ ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
							if string(key.Marshal()) != string(signer.PublicKey().Marshal()) {
								return nil, errors.New("incorrect key")
							}
							return nil, nil
						}}
						key := hostKey
						if mode == "host-key-change" && rebooted.Load() {
							key = changedKey
						}
						config.AddHostKey(key)
						server, channels, requests, err := ssh.NewServerConn(conn, config)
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
							for request := range requests {
								if request.Type != "exec" {
									request.Reply(false, nil)
									continue
								}
								var exec struct{ Command string }
								if err := ssh.Unmarshal(request.Payload, &exec); err != nil {
									ch.Close()
									return
								}
								request.Reply(true, nil)
								exit := uint32(0)
								switch {
								case tc.agent && strings.Contains(exec.Command, "google-guest-agent.service"):
									e := agentSuccess()
									e.UUID = identity.UUID
									if rebooted.Load() {
										e.BootID = rebootID
										if mode == "agent-stale" {
											e.BootID = initialID
										}
										if mode == "agent-wrong-instance" {
											e.InstanceID = "123"
										}
										if mode == "agent-cloudinit" {
											e.CloudInitRan = true
										}
									}
									data, _ := json.Marshal(e)
									ch.Write(data)
								case tc.startup && strings.Contains(exec.Command, "google-startup-scripts.service"):
									e := startupSuccess()
									if rebooted.Load() {
										e.BootID = rebootID
										if mode == "startup-stale" {
											e.BootID = initialID
										}
										if mode == "startup-failed" {
											e.Successes, e.Failures = 0, []string{"startup-script exit status 7"}
										}
									}
									data, _ := json.Marshal(e)
									ch.Write(data)
								case strings.Contains(exec.Command, "python3 -c"):
									e := Evidence{Complete: true, CurrentBoot: true, BootID: initialID, Datasource: datasource, InstanceID: identity.InstanceID, Manufacturer: identity.Manufacturer, Product: identity.Product, UUID: identity.UUID, ChassisAssetTag: identity.ChassisAssetTag}
									if rebooted.Load() {
										e.BootID = rebootID
										if mode == "stale-status" {
											e.CurrentBoot = false
										}
										if mode == "extra-boot" {
											e.BootID = "00000000-0000-4000-8000-000000000003"
										}
										if mode == "wrong-instance" {
											e.InstanceID = "i-00000000000000000"
										}
									}
									data, _ := json.Marshal(e)
									ch.Write(data)
								case strings.Contains(exec.Command, "/sbin/reboot"):
									if mode != "no-reboot" {
										rebooted.Store(true)
									}
								case strings.Contains(exec.Command, "cat /proc/sys/kernel/random/boot_id"):
									id := initialID
									if rebooted.Load() {
										id = rebootID
									}
									ch.Write([]byte(id + "\n"))
								default:
									if rebooted.Load() {
										afterCommands.Add(1)
										if mode == "workload-failure" {
											exit = 7
										}
									} else {
										beforeCommands.Add(1)
									}
								}
								ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{exit}))
								ch.Close()
								break
							}
						}
					}()
				}
			}()
			dir := t.TempDir()
			result, err := Verify(ctx, Options{
				Reboot: true, GuestAgent: tc.agent, VerifyStartupScript: tc.startup, User: "debian", Signer: signer, Identity: identity, InstanceID: identity.InstanceID, Directory: dir, Commands: []string{"check workload"},
				Dial: func(ctx context.Context) (net.Conn, error) {
					return (&net.Dialer{}).DialContext(ctx, "tcp", listener.Addr().String())
				},
			})
			cancel()
			listener.Close()
			<-serverDone
			if mode == "success" {
				if err != nil {
					t.Fatalf("reboot failed: %v %+v", err, result.Checks)
				}
				if len(result.Boots) != 2 || result.Boots[0].BootID == result.Boots[1].BootID {
					t.Fatalf("missing boot transition: %+v", result.Boots)
				}
				if beforeCommands.Load() != 1 || afterCommands.Load() != 1 {
					t.Fatal("assertions did not run on both boots")
				}
				evidenceFile := "guest-evidence.json"
				if tc.agent {
					evidenceFile = "guest-agent-evidence.json"
					if result.GuestAgentEvidence == nil || result.RebootGuestAgentEvidence == nil || result.Evidence != nil || result.RebootEvidence != nil || result.RebootGuestAgentEvidence.BootID != rebootID {
						t.Fatalf("native agent evidence did not follow both boots: %+v", result)
					}
				}
				if _, err := os.Stat(filepath.Join(dir, "reboot", evidenceFile)); err != nil {
					t.Fatal(err)
				}
				if tc.startup && (result.StartupScriptEvidence == nil || result.RebootStartupScriptEvidence == nil || result.StartupScriptEvidence.BootID != initialID || result.RebootStartupScriptEvidence.BootID != rebootID) {
					t.Fatalf("startup evidence did not follow both boots: %+v", result)
				}
				return
			}
			if err == nil {
				t.Fatalf("%s unexpectedly passed: %+v", mode, result.Checks)
			}
			if tc.startup && result.RebootStartupScriptEvidence == nil {
				t.Fatal("failed second-boot startup evidence was not retained")
			}
			if tc.agent && result.RebootGuestAgentEvidence == nil {
				t.Fatal("failed second-boot agent evidence was not retained")
			}
			checkName, want := "reboot-boot-id", report.Inconclusive
			switch mode {
			case "host-key-change":
				want = report.Failed
			case "stale-status":
				checkName = "reboot-cloud-init"
			case "extra-boot":
				checkName = "reboot-boot-identity"
				want = report.Failed
			case "wrong-instance":
				checkName = "reboot-instance-identity"
				want = report.Failed
			case "workload-failure":
				checkName = "reboot-workload-1"
				want = report.Failed
			case "startup-stale":
				checkName, want = "reboot-gce-startup-boot", report.Failed
			case "startup-failed":
				checkName, want = "reboot-gce-startup-script", report.Failed
			case "agent-stale":
				checkName, want = "reboot-gce-agent-boot", report.Failed
			case "agent-wrong-instance":
				checkName, want = "reboot-gce-agent-instance", report.Failed
			case "agent-cloudinit":
				checkName, want = "reboot-gce-agent-cloud-init-inactive", report.Unsupported
			}
			for _, check := range result.Checks {
				if check.Name == checkName && check.Status == want {
					if mode == "extra-boot" {
						if _, err := os.Stat(filepath.Join(dir, "reboot", "guest-evidence.json")); err != nil {
							t.Fatal(err)
						}
					}
					return
				}
			}
			t.Fatalf("expected %s=%s, got %+v (%v)", checkName, want, result.Checks, err)
		})
	}
}
