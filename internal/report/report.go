// SPDX-License-Identifier: MIT OR Apache-2.0

package report

import (
	"encoding/json"
	"os"
	"path/filepath"
	"time"

	"pouf/internal/image"
	"pouf/internal/network"
	"pouf/internal/provider"
)

type Status string

const (
	Passed       Status = "passed"
	Failed       Status = "failed"
	Unsupported  Status = "unsupported"
	Inconclusive Status = "inconclusive"
)

type Check struct {
	Name     string `json:"name"`
	Status   Status `json:"status"`
	Detail   string `json:"detail"`
	Required bool   `json:"required"`
}

type Boot struct {
	Name                  string `json:"name"`
	BootID                string `json:"boot_id"`
	Evidence              string `json:"evidence"`
	SSHHostKeyFingerprint string `json:"ssh_host_key_fingerprint"`
}

type Instance struct {
	Name       string `json:"name"`
	InstanceID string `json:"instance_id"`
	Report     string `json:"report"`
}

// InputDigest records a user-supplied launch input other than the source
// image, such as UEFI firmware, by its SHA-256 before and after the run.
type InputDigest struct {
	Name          string `json:"name"`
	Path          string `json:"path"`
	SHA256        string `json:"sha256,omitempty"`
	PostRunSHA256 string `json:"post_run_sha256,omitempty"`
}

type AzureFabric struct {
	GoalStates uint64 `json:"goal_states"`
	Ready      uint64 `json:"ready_reports"`
	NotReady   uint64 `json:"not_ready_reports"`
	LastState  string `json:"last_state,omitempty"`
}

// ConfigFile is a configuration file that contributed to a run.
type ConfigFile struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
}

// Invocation records how a run was configured so that it can be repeated
// without the original configuration files. File-valued options such as
// --ssh-key and --user-data appear as paths only, never as contents.
type Invocation struct {
	ConfigFiles  []ConfigFile   `json:"config_files,omitempty"`
	ProfileChain []string       `json:"profile_chain,omitempty"`
	Options      map[string]any `json:"options,omitempty"`
	// Seed is the identity seed the run used: the --seed value ("flag") or
	// one the runner drew ("random"). Passing it as --seed reproduces the
	// derived identities. Reproduce says what else must match.
	Seed       string `json:"seed,omitempty"`
	SeedSource string `json:"seed_source,omitempty"`
	Reproduce  string `json:"reproduce,omitempty"`
}

type Report struct {
	Invocation                  *Invocation        `json:"invocation,omitempty"`
	QEMUBinaryPath              string             `json:"qemu_binary,omitempty"`
	VMBusBackendEvidence        string             `json:"vmbus_backend_evidence,omitempty"`
	VMBusHeartbeatEvidence      string             `json:"vmbus_heartbeat_evidence,omitempty"`
	AzureFabric                 *AzureFabric       `json:"azure_fabric,omitempty"`
	ProvisioningMedia           string             `json:"provisioning_media,omitempty"`
	ProvisioningMediaSHA256     string             `json:"provisioning_media_sha256,omitempty"`
	GuestAgentEvidence          string             `json:"guest_agent_evidence,omitempty"`
	RebootGuestAgentEvidence    string             `json:"reboot_guest_agent_evidence,omitempty"`
	StartupScriptSHA256         string             `json:"startup_script_sha256,omitempty"`
	StartupScriptEvidence       string             `json:"startup_script_evidence,omitempty"`
	RebootStartupScriptEvidence string             `json:"reboot_startup_script_evidence,omitempty"`
	MetadataControlSocket       string             `json:"metadata_control_socket,omitempty"`
	MetadataUpdates             uint64             `json:"metadata_updates,omitempty"`
	Instances                   []Instance         `json:"instances,omitempty"`
	CachedImage                 *image.Info        `json:"cached_image,omitempty"`
	Boots                       []Boot             `json:"boots,omitempty"`
	RebootEvidence              string             `json:"reboot_evidence,omitempty"`
	Profile                     string             `json:"profile"`
	EBSVolumeID                 string             `json:"ebs_volume_id,omitempty"`
	GCEDiskDeviceName           string             `json:"gce_disk_device_name,omitempty"`
	MachineIdentity             *provider.Identity `json:"machine_identity,omitempty"`
	SSHHostKeyFingerprint       string             `json:"ssh_host_key_fingerprint,omitempty"`
	GuestEvidence               string             `json:"guest_evidence,omitempty"`
	InstanceID                  string             `json:"instance_id,omitempty"`
	// IdentitySource is "explicit" (--instance-id or a caller-supplied ID)
	// or "seed" (derived from invocation.seed) when InstanceID is set.
	IdentitySource string `json:"identity_source,omitempty"`
	// Clock is the pinned guest RTC start time (--clock), RFC 3339 UTC.
	Clock              string           `json:"clock,omitempty"`
	Network            network.Snapshot `json:"network"`
	SchemaVersion      int              `json:"schema_version"`
	Scope              string           `json:"scope"`
	Status             Status           `json:"status"`
	StartedAt          time.Time        `json:"started_at"`
	FinishedAt         time.Time        `json:"finished_at"`
	Image              image.Info       `json:"image"`
	FirmwareInputs     []InputDigest    `json:"firmware_inputs,omitempty"`
	GuestDiskSizeBytes int64            `json:"guest_disk_size_bytes,omitempty"`
	Architecture       string           `json:"architecture"`
	Boot               string           `json:"boot"`
	Accelerator        string           `json:"accelerator"`
	Command            []string         `json:"command"`
	QEMUVersion        string           `json:"qemu_version,omitempty"`
	Directory          string           `json:"directory"`
	Checks             []Check          `json:"checks"`
	Error              string           `json:"error,omitempty"`
}

func (r *Report) Add(name string, status Status, required bool, detail string) {
	r.Checks = append(r.Checks, Check{Name: name, Status: status, Required: required, Detail: detail})
}

// Complete derives the overall status from the required checks. A report
// that records an operational error is never passed, even if every check
// that was added before the error passed.
func (r *Report) Complete() {
	r.FinishedAt = time.Now().UTC()
	r.Status = Passed
	for _, c := range r.Checks {
		if c.Required && c.Status == Failed {
			r.Status = Failed
			return
		}
		if c.Required && c.Status != Passed {
			r.Status = Inconclusive
		}
	}
	if r.Status == Passed && r.Error != "" {
		r.Status = Inconclusive
	}
}

func (r *Report) Save() error {
	data, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(r.Directory, ".report-*.json")
	if err != nil {
		return err
	}
	name := f.Name()
	defer os.Remove(name)
	if _, err = f.Write(append(data, '\n')); err != nil {
		f.Close()
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	return os.Rename(name, filepath.Join(r.Directory, "report.json"))
}
