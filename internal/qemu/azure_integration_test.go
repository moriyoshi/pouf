package qemu

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"pouf/internal/image"
	"pouf/internal/provider/azure"
	"pouf/internal/report"
	"pouf/internal/verify"
)

func TestAzureProvisioningIntegration(t *testing.T) {
	path := os.Getenv("POUF_CLOUD_INIT_IMAGE")
	user := os.Getenv("POUF_CLOUD_INIT_USER")
	if os.Getenv("POUF_INTEGRATION") != "1" || path == "" || user == "" {
		t.Skip("set POUF_INTEGRATION, POUF_CLOUD_INIT_IMAGE, and POUF_CLOUD_INIT_USER")
	}
	cfg := Config{Arch: runtime.GOARCH, Accel: "tcg", MemoryMiB: 1024, CPUs: 2, Profile: "azure", VerifyProvisioning: true, SSHUser: user}
	switch cfg.Arch {
	case "arm64":
		cfg.Boot = "uefi"
		cfg.FirmwareCode = "/usr/share/AAVMF/AAVMF_CODE.fd"
		cfg.FirmwareVars = "/usr/share/AAVMF/AAVMF_VARS.fd"
		for _, p := range []string{cfg.FirmwareCode, cfg.FirmwareVars} {
			if _, err := os.Stat(p); err != nil {
				t.Skip("AAVMF firmware not installed")
			}
		}
	case "amd64":
		cfg.Boot = "bios"
	default:
		t.Skip("unsupported integration ISA")
	}
	for _, binary := range []string{cfg.Binary(), "qemu-img", "xorriso"} {
		if _, err := exec.LookPath(binary); err != nil {
			t.Skipf("%s not installed", binary)
		}
	}
	info, err := image.Inspect(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	_, userKey, keyErr := verify.Key()
	if keyErr != nil {
		t.Fatal(keyErr)
	}
	const userData = "#cloud-config\npackage_update: false\npackage_upgrade: false\nwrite_files:\n  - path: /var/tmp/pouf-azure-provisioned\n    permissions: '0644'\n    content: ready\nruncmd:\n  - [sh, -c, 'echo POUF_AZURE_USER_DATA_READY > /dev/console']\n"
	for _, fail := range []bool{false, true} {
		t.Run(map[bool]string{false: "success", true: "workload-failure"}[fail], func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
			defer cancel()
			command := "test \"$(cat /var/tmp/pouf-azure-provisioned)\" = ready"
			if fail {
				command = "exit 7"
			}
			r, err := Run(ctx, RunOptions{
				Image: info, Config: cfg, OutputRoot: t.TempDir(),
				ExpectSerial:   regexp.MustCompile("POUF_AZURE_USER_DATA_READY"),
				AzureMetadata:  azure.Config{UserData: []byte(userData), PublicKeys: []string{userKey}},
				AssertCommands: []string{command, "grep -F '" + userKey + "' ~/.ssh/authorized_keys >/dev/null"},
			})
			if r != nil && (err != nil) != fail {
				if data, readErr := os.ReadFile(filepath.Join(r.Directory, "serial.log")); readErr == nil {
					if len(data) > 3500 {
						data = data[len(data)-3500:]
					}
					t.Logf("serial tail: %s", data)
				}
			}
			if r == nil {
				t.Fatalf("missing report: %v", err)
			}
			want := report.Passed
			if fail {
				want = report.Failed
			}
			if r.Status != want || !fail && err != nil || fail && err == nil {
				t.Fatalf("expected %s; got %s, error %v, checks %+v", want, r.Status, err, r.Checks)
			}
			checks := map[string]report.Status{}
			for _, c := range r.Checks {
				checks[c.Name] = c.Status
			}
			for _, name := range []string{"ssh-key-delivery", "cloud-init", "datasource-selected", "machine-identity", "instance-identity", "serial-assertion", "source-unchanged", "azure-fabric-ready", "azure-provisioning-media", "azure-detection"} {
				if checks[name] != report.Passed {
					t.Errorf("%s: %s", name, checks[name])
				}
			}
			if !fail && checks["workload-2"] != report.Passed {
				t.Fatal("user-supplied key was not preserved")
			}
			if checks["workload-1"] != want {
				t.Fatalf("workload status: %s", checks["workload-1"])
			}
			if r.Scope != "azure-provisioning" || r.ProvisioningMedia == "" || r.ProvisioningMediaSHA256 == "" || r.AzureFabric == nil || r.AzureFabric.Ready == 0 {
				t.Fatalf("missing Azure platform evidence: %+v", r)
			}
			if r.Network.WireServerRequests == 0 || r.Network.MetadataRequests == 0 {
				t.Fatal("missing Azure network request counters")
			}
			if r.Network.SSHAddress != "" {
				t.Fatal("verification exposed a host SSH listener")
			}
			if r.SSHHostKeyFingerprint == "" || r.GuestEvidence == "" {
				t.Fatal("missing authenticated guest evidence")
			}
			if _, err := os.Stat(filepath.Join(r.Directory, "guest-evidence.json")); err != nil {
				t.Fatal(err)
			}
			t.Logf("Azure chassis detection, optical OVF, IMDS and fabric Ready, cloud-init, user data, serial marker, source preservation: %s; workload: %s", report.Passed, want)
		})
	}
}

// This diagnostic captures native Azure disk discovery even when unrelated
// cloud-init errors prevent the authenticated provisioning assertions.
func TestAzureNVMeNativeIDInspection(t *testing.T) {
	path, binary := os.Getenv("POUF_CLOUD_INIT_IMAGE"), os.Getenv("POUF_AZURE_NVME_QEMU")
	code, vars := os.Getenv("POUF_AZURE_NVME_UEFI_CODE"), os.Getenv("POUF_AZURE_NVME_UEFI_VARS")
	if os.Getenv("POUF_AZURE_NVME_INSPECT_GUEST") != "1" || path == "" || binary == "" || code == "" || vars == "" {
		t.Skip("set POUF_AZURE_NVME_INSPECT_GUEST and the Azure NVMe image and firmware paths")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	info, err := image.Inspect(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	script := `echo POUF_NATIVE_BEGIN; command -v azure-nvme-id || true; if command -v azure-nvme-id >/dev/null; then azure-nvme-id || true; fi; ls -l /dev/disk/azure/ 2>&1 || true; udevadm info --query=property --name=/dev/nvme0n1 | grep -E '^(ID_MODEL|ID_SERIAL|AZURE_[^=]*)=' || true; root=$(findmnt -n -o SOURCE /); disk=$(lsblk -no PKNAME "$root"); if command -v azure-nvme-id >/dev/null && [ "$disk" = nvme0n1 ] && [ "$(readlink -f /dev/disk/azure/os)" = "/dev/$disk" ] && udevadm info --query=property --name="/dev/$disk" | grep -qx 'AZURE_DISK_TYPE=os'; then printf 'POUF_NATIVE_%s\n' OK; else printf 'POUF_NATIVE_%s\n' FAIL; fi; echo POUF_NATIVE_END`
	r, err := Run(ctx, RunOptions{
		Image: info, OutputRoot: t.TempDir(),
		Config:        Config{Arch: "amd64", Boot: "uefi", FirmwareCode: code, FirmwareVars: vars, Accel: "tcg", MemoryMiB: 1024, CPUs: 2, Profile: "azure", RootDevice: "azure-nvme", QEMUBinary: binary},
		AzureMetadata: azure.Config{UserData: []byte("#cloud-config\nruncmd:\n  - [sh, -c, " + strconv.Quote(script) + "]\n")},
		ExpectSerial:  regexp.MustCompile(`POUF_NATIVE_END`),
	})
	if r == nil {
		t.Fatalf("missing report: %v", err)
	}
	serial, readErr := os.ReadFile(filepath.Join(r.Directory, "serial.log"))
	if readErr != nil {
		t.Fatal(readErr)
	}
	if i := strings.LastIndex(string(serial), "POUF_NATIVE_BEGIN"); i >= 0 {
		t.Logf("native disk identification:\n%s", serial[i:])
	}
	if err != nil || r.Status != report.Passed || !strings.Contains(string(serial), "POUF_NATIVE_BEGIN") ||
		!strings.Contains(string(serial), "POUF_NATIVE_OK") || strings.Contains(string(serial), "POUF_NATIVE_FAIL") {
		if len(serial) > 4000 {
			serial = serial[len(serial)-4000:]
		}
		t.Fatalf("native identification diagnostic: %v %+v\n%s", err, r.Checks, serial)
	}
}

// This checks the Azure NVMe accelerator model and namespace identity on the
// generic QEMU controller; it does not claim Azure PCI or MANA emulation.
func TestAzureNVMeGuestIntegration(t *testing.T) {
	path, user, binary := os.Getenv("POUF_CLOUD_INIT_IMAGE"), os.Getenv("POUF_CLOUD_INIT_USER"), os.Getenv("POUF_AZURE_NVME_QEMU")
	code, vars := os.Getenv("POUF_AZURE_NVME_UEFI_CODE"), os.Getenv("POUF_AZURE_NVME_UEFI_VARS")
	if path == "" || user == "" || binary == "" || code == "" || vars == "" {
		t.Skip("set POUF_CLOUD_INIT_IMAGE, POUF_CLOUD_INIT_USER and POUF_AZURE_NVME_QEMU/UEFI_CODE/UEFI_VARS")
	}
	timeout := 6 * time.Minute
	if os.Getenv("POUF_AZURE_NVME_INSPECT_GUEST") == "1" {
		timeout = 10 * time.Minute
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	info, err := image.Inspect(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	for _, file := range []string{code, vars} {
		digest, err := image.Digest(ctx, file)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			actual, err := image.Digest(context.Background(), file)
			if err != nil || actual != digest {
				t.Errorf("firmware source changed: %s: %v", file, err)
			}
		})
	}
	command := `set -e
root=$(findmnt -n -o SOURCE /)
disk=$(lsblk -no PKNAME "$root")
test "$disk" = nvme0n1
test "$(cat /sys/class/nvme/nvme0/model | xargs)" = 'MSFT NVMe Accelerator v1.0'
test "$(cat /sys/class/block/$disk/nsid)" = 1
sudo -n python3 - <<'PY'
import ctypes, fcntl, os
class Command(ctypes.Structure):
    _fields_ = [(name, typ) for name, typ in (
        ('opcode', ctypes.c_uint8), ('flags', ctypes.c_uint8), ('reserved', ctypes.c_uint16),
        ('nsid', ctypes.c_uint32), ('cdw2', ctypes.c_uint32), ('cdw3', ctypes.c_uint32),
        ('metadata', ctypes.c_uint64), ('addr', ctypes.c_uint64),
        ('metadata_len', ctypes.c_uint32), ('data_len', ctypes.c_uint32),
        ('cdw10', ctypes.c_uint32), ('cdw11', ctypes.c_uint32), ('cdw12', ctypes.c_uint32),
        ('cdw13', ctypes.c_uint32), ('cdw14', ctypes.c_uint32), ('cdw15', ctypes.c_uint32),
        ('timeout_ms', ctypes.c_uint32), ('result', ctypes.c_uint32))]
assert ctypes.sizeof(Command) == 72
buf = ctypes.create_string_buffer(4096)
cmd = Command(opcode=6, addr=ctypes.addressof(buf), data_len=len(buf), cdw10=1)
fd = os.open('/dev/nvme0', os.O_RDONLY)
try:
    assert fcntl.ioctl(fd, 0xc0484e41, cmd, True) == 0
finally:
    os.close(fd)
assert buf.raw[24:64].rstrip(b' ') == b'MSFT NVMe Accelerator v1.0'
PY`
	commands := []string{command}
	if os.Getenv("POUF_AZURE_NVME_INSPECT_GUEST") == "1" {
		commands = append(commands, `set -e
printf 'Azure disk utility: '; command -v azure-nvme-id || true
printf 'Azure disk links:\n'; ls -l /dev/disk/azure/ 2>/dev/null || true
printf 'NVMe udev properties:\n'; udevadm info --query=property --name=/dev/nvme0n1 | grep -E '^(ID_MODEL|ID_SERIAL|AZURE_[^=]*)=' || true`)
	}
	r, err := Run(ctx, RunOptions{
		Image: info, OutputRoot: t.TempDir(),
		Config: Config{Arch: "amd64", Boot: "uefi", FirmwareCode: code, FirmwareVars: vars,
			Accel: "tcg", MemoryMiB: 1024, CPUs: 2, Profile: "azure", RootDevice: "azure-nvme",
			QEMUBinary: binary, VerifyProvisioning: true, SSHUser: user},
		AssertCommands: commands,
	})
	if r != nil && os.Getenv("POUF_AZURE_NVME_INSPECT_GUEST") == "1" {
		if data, readErr := os.ReadFile(filepath.Join(r.Directory, "provisioning.log")); readErr == nil {
			t.Logf("guest identification: %s", data)
		}
	}
	if err != nil || r == nil || r.Status != report.Passed {
		if r != nil {
			for _, name := range []string{"guest-evidence.json", "provisioning.log", "serial.log", "qemu.log"} {
				if data, readErr := os.ReadFile(filepath.Join(r.Directory, name)); readErr == nil {
					if len(data) > 4000 {
						data = data[len(data)-4000:]
					}
					t.Logf("%s: %s", name, data)
				}
			}
		}
		t.Fatalf("Azure NVMe guest: %v, %+v", err, r)
	}
	checks := map[string]report.Status{}
	for _, check := range r.Checks {
		checks[check.Name] = check.Status
	}
	for _, name := range []string{"source-unchanged", "provider-device-capabilities", "workload-1", "azure-provisioning-media"} {
		if checks[name] != report.Passed {
			t.Errorf("%s: %s", name, checks[name])
		}
	}
}
