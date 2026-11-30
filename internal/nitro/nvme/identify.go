// SPDX-License-Identifier: MIT OR Apache-2.0

package nvme

// Identify fields follow the NVMe 1.4b specification, section 5.15:
// https://nvmexpress.org/wp-content/uploads/NVM-Express-1_4b-2020.09.21-Ratified.pdf
// EBS serial, model, and mapping conventions are documented by AWS:
// https://docs.aws.amazon.com/ebs/latest/userguide/identify-nvme-ebs-device.html
import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"strings"
)

const IdentifySize = 4096

var ErrIdentity = errors.New("invalid NVMe identity")

type Provider uint8

const (
	EBS Provider = iota
	GCE
)

// Identity describes a single namespace. This data is not proof of a full
// EBS controller implementation or of EBS vendor-command compatibility.
type Identity struct {
	Provider      Provider
	VolumeID      string
	DeviceName    string
	CapacityBytes uint64
	BlockSize     uint32
	discard       bool // Set by the controller from its backend's capability.
	volatileCache bool // Set only when the controller implements cache control.
}

func (i Identity) Validate() error {
	switch i.Provider {
	case EBS:
		if !strings.HasPrefix(i.VolumeID, "vol-") || (len(i.VolumeID) != 12 && len(i.VolumeID) != 21) {
			return ErrIdentity
		}
		for _, b := range []byte(i.VolumeID[4:]) {
			if !(b >= '0' && b <= '9') && !(b >= 'a' && b <= 'f') {
				return ErrIdentity
			}
		}
		if len(i.DeviceName) == 0 || len(i.DeviceName) > 32 {
			return ErrIdentity
		}
		for _, b := range []byte(i.DeviceName) {
			if b < 0x21 || b > 0x7e {
				return ErrIdentity
			}
		}
	case GCE:
		if i.VolumeID != "" || len(i.DeviceName) == 0 || len(i.DeviceName) > 63 {
			return ErrIdentity
		}
		for pos, b := range []byte(i.DeviceName) {
			letter := b >= 'a' && b <= 'z'
			digit := b >= '0' && b <= '9'
			if !(letter || digit || (b == '-' && pos != 0 && pos != len(i.DeviceName)-1)) || (pos == 0 && !letter) {
				return ErrIdentity
			}
		}
	default:
		return ErrIdentity
	}
	if (i.BlockSize != 512 && i.BlockSize != 4096) || i.CapacityBytes == 0 || i.CapacityBytes%uint64(i.BlockSize) != 0 {
		return ErrIdentity
	}
	return nil
}

func padASCII(dst []byte, src string) {
	for i := range dst {
		dst[i] = ' '
	}
	copy(dst, src)
}

// IdentifyController returns a 4096-byte Identify Controller payload.
func (i Identity) IdentifyController() ([IdentifySize]byte, error) {
	var b [IdentifySize]byte
	if err := i.Validate(); err != nil {
		return b, err
	}
	if i.Provider == GCE {
		binary.LittleEndian.PutUint16(b[0:], 0x1ae0)
		binary.LittleEndian.PutUint16(b[2:], 0x1ae0)
		padASCII(b[4:24], "nvme_card-pd")
		padASCII(b[24:64], "nvme_card-pd")
		padASCII(b[64:72], "2")
	} else {
		binary.LittleEndian.PutUint16(b[0:], 0x1d0f)
		binary.LittleEndian.PutUint16(b[2:], 0x1d0f)
		padASCII(b[4:24], "vol"+i.VolumeID[4:])
		padASCII(b[24:64], "Amazon Elastic Block Store")
		padASCII(b[64:72], "1.0")
	}
	b[77] = 8 // 1 MiB at the minimum 4 KiB controller page size.
	binary.LittleEndian.PutUint32(b[80:], 0x00010300)
	b[260] = 3                  // One firmware slot, read-only.
	b[512], b[513] = 0x66, 0x44 // 64-byte SQEs and 16-byte CQEs.
	binary.LittleEndian.PutUint32(b[516:], 1)
	oncs := uint16(1 << 3) // Write Zeroes.
	if i.discard {
		oncs |= 1 << 2 // Dataset Management.
	}
	binary.LittleEndian.PutUint16(b[520:], oncs)
	if i.volatileCache {
		b[525] = 1
	}
	if i.Provider == GCE {
		copy(b[768:1024], "nqn.2014-08.org.nvmexpress:1ae00000nvme_card-pd")
	} else {
		copy(b[768:1024], "nqn.2014-08.org.nvmexpress:aws:"+i.VolumeID)
		padASCII(b[3072:3104], i.DeviceName)
	}
	return b, nil
}

// IdentifyNamespace reports a single, fully provisioned namespace.
func (i Identity) IdentifyNamespace() ([IdentifySize]byte, error) {
	var b [IdentifySize]byte
	if err := i.Validate(); err != nil {
		return b, err
	}
	blocks := i.CapacityBytes / uint64(i.BlockSize)
	binary.LittleEndian.PutUint64(b[0:], blocks)
	binary.LittleEndian.PutUint64(b[8:], blocks)
	binary.LittleEndian.PutUint64(b[16:], blocks)
	if i.discard {
		b[33] = 1 | 1<<3 // Deallocated blocks read zero; Write Zeroes DEAC supported.
	}
	if i.BlockSize == 512 {
		b[130] = 9
	} else {
		b[130] = 12
	}
	if i.Provider == GCE {
		// Google's Apache-2.0 guest-configs reader extracts device_name from
		// the NUL-terminated vendor-specific area beginning at byte 384.
		// https://github.com/GoogleCloudPlatform/guest-configs/blob/master/src/lib/udev/google_nvme_id
		data, err := json.Marshal(struct {
			DeviceName string `json:"device_name"`
		}{i.DeviceName})
		if err != nil || len(data) >= len(b)-384 {
			return [IdentifySize]byte{}, ErrIdentity
		}
		copy(b[384:], data)
	}
	return b, nil
}
