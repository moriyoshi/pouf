// SPDX-License-Identifier: MIT OR Apache-2.0

package storvsp

import "fmt"

type scsiResult struct {
	data           []byte
	key, asc, ascq byte
}

func illegal(asc byte) scsiResult { return scsiResult{key: 5, asc: asc} }

func (c *Controller) execute(packet []byte, data Buffer, dataLen int, out [PacketSize]byte) ([PacketSize]byte, error) {
	s := packet[12:]
	r := out[12:]
	// Echo only routing fields, never the request CDB as sense data.
	// Guests use either the SRB size (52) or the enclosing VSTOR
	// command size (64) for the length field. Preserve the selected form.
	length := le.Uint16(s[:2])
	if length == PacketSize {
		le.PutUint16(r[:2], PacketSize)
	} else {
		le.PutUint16(r[:2], 52)
	}
	copy(r[4:9], s[4:9])
	r[10] = s[10]
	transfer := uint64(le.Uint32(s[12:16]))
	if (length != 52 && length != PacketSize) || s[8] == 0 || s[8] > 16 || s[9] > 20 ||
		s[10] > DataUnknown || transfer > MaxTransfer || transfer != uint64(dataLen) {
		le.PutUint32(out[8:12], StatusInvalidParameter)
		r[2] = 6 // SRB_STATUS_INVALID_REQUEST
		return out, nil
	}
	flags := le.Uint32(s[40:44]) & 0xc0
	firmwareFlags := c.state.Version == FirmwareProtocolVersion && flags == 0
	if transfer != 0 && (s[10] == DataUnknown || (s[10] == DataRead && flags != 0x40 && !firmwareFlags) ||
		(s[10] == DataWrite && flags != 0x80 && !firmwareFlags)) {
		le.PutUint32(out[8:12], StatusInvalidParameter)
		r[2] = 6
		return out, nil
	}
	c.state.Commands++
	var result scsiResult
	if (s[5] != 0 || s[6] != 0) && s[7] == 0 && s[16] == 0xa0 && s[10] == DataRead && transfer >= 16 {
		// REPORT LUNS on empty targets returns
		// a successful empty list so enumeration can continue. Validate the
		// command before replacing the result with the empty list.
		var err error
		result, err = c.command(s[16:16+int(s[8])], s[10], int(transfer), data)
		if err != nil {
			return out, err
		}
		if result.key == 0 {
			result.data = make([]byte, 8)
		}
	} else if s[5] != 0 || s[6] != 0 || s[7] != 0 {
		// Standard INQUIRY must describe an absent logical unit rather than
		// returning an all-zero buffer, which looks like a real disk.
		if s[16] == 0x12 && s[17] == 0 && s[18] == 0 {
			var err error
			result, err = c.command(s[16:16+int(s[8])], s[10], int(transfer), data)
			if err != nil {
				return out, err
			}
			if result.key == 0 && len(result.data) > 0 {
				// Keep the full response length in the standard INQUIRY
				// header, even when the guest requested only a prefix.
				var additionalLength byte
				if len(result.data) >= 5 {
					additionalLength = result.data[4]
				}
				clear(result.data)
				result.data[0] = 0x7f
				if len(result.data) >= 5 {
					result.data[4] = additionalLength
				}
			}
		} else {
			le.PutUint32(out[8:12], 0xc00000c0) // STATUS_DEVICE_DOES_NOT_EXIST
			r[2], r[3] = 0x20, 2                // SRB_STATUS_INVALID_LUN, CHECK CONDITION
			return out, nil
		}
	} else {
		var err error
		result, err = c.command(s[16:16+int(s[8])], s[10], int(transfer), data)
		if err != nil {
			return out, err
		}
	}
	if result.key != 0 {
		c.state.CheckConditions++
		c.sense = [18]byte{0: 0x70, 2: result.key, 7: 10, 12: result.asc, 13: result.ascq}
		r[2] = 4 // SRB_STATUS_ERROR
		r[3] = 2 // CHECK CONDITION
		senseLen := min(int(s[9]), len(c.sense))
		if senseLen != 0 && le.Uint32(s[40:44])&0x20 == 0 {
			r[2] |= 0x80
			r[9] = byte(senseLen)
			copy(r[16:36], c.sense[:senseLen])
		}
		return out, nil
	}
	actual := len(result.data)
	if actual != 0 {
		n, err := data.WriteAt(result.data, 0)
		if err != nil || n != actual {
			return out, fmt.Errorf("guest DMA write: %d/%d: %v", n, actual, err)
		}
	}
	// Read/write commands perform their transfer inside command().
	if actual == 0 && (isReadWrite(s[16]) || s[16] == 0x42) {
		actual = int(transfer)
	}
	r[2] = 1
	le.PutUint32(r[12:16], uint32(actual))
	return out, nil
}

func isReadWrite(op byte) bool {
	return op == 0x08 || op == 0x0a || op == 0x28 || op == 0x2a || op == 0x88 || op == 0x8a || op == 0xa8 || op == 0xaa
}

// UNMAP and VPD field layouts: FreeBSD scsi_all.h (BSD-2-Clause):
// https://raw.githubusercontent.com/freebsd/freebsd-src/main/sys/cam/scsi/scsi_all.h
const (
	maxUnmapBytes       = 64 << 20
	maxUnmapDescriptors = 64
)

func (c *Controller) discarder() Discarder {
	if c.optical || c.disk.ReadOnly() {
		return nil
	}
	d, ok := c.disk.(Discarder)
	if !ok || !d.DiscardSupported() {
		return nil
	}
	return d
}

func (c *Controller) command(cdb []byte, direction byte, transfer int, data Buffer) (scsiResult, error) {
	op := cdb[0]
	size := 0
	switch op >> 5 {
	case 0:
		size = 6
	case 1, 2:
		size = 10
	case 4:
		size = 16
	case 5:
		size = 12
	}
	if len(cdb) != size || size == 0 {
		return illegal(0x24), nil
	}
	// READ TOC uses control byte 0x40 for the legacy multisession query.
	// Other vendor bits, linked commands and ACA are unsupported.
	legacySession := c.optical && op == 0x43 && cdb[len(cdb)-1] == 0x40
	if cdb[len(cdb)-1] != 0 && !legacySession {
		return illegal(0x24), nil
	}
	input := func(payload []byte, allocation uint64) (scsiResult, error) {
		if allocation == 0 && transfer == 0 && direction == DataUnknown {
			return scsiResult{}, nil
		}
		if direction != DataRead {
			return illegal(0x24), nil
		}
		n := min(uint64(len(payload)), allocation, uint64(transfer))
		return scsiResult{data: payload[:int(n)]}, nil
	}
	noData := func() (scsiResult, error) {
		if transfer != 0 {
			return illegal(0x24), nil
		}
		return scsiResult{}, nil
	}
	if isReadWrite(op) {
		return c.readWrite(cdb, direction, transfer, data)
	}
	switch op {
	case 0x00: // TEST UNIT READY
		if !zero(cdb[1:5]) {
			return illegal(0x24), nil
		}
		return noData()
	case 0x03: // REQUEST SENSE (fixed format)
		if cdb[1] != 0 || !zero(cdb[2:4]) {
			return illegal(0x24), nil
		}
		sense := c.sense
		if sense[0] == 0 {
			sense[0] = 0x70
			sense[7] = 10
		}
		result, err := input(sense[:], uint64(cdb[4]))
		if result.key == 0 && err == nil {
			c.sense = [18]byte{}
		}
		return result, err
	case 0x12: // INQUIRY, standard and supported VPD pages
		if cdb[1] & ^byte(1) != 0 {
			return illegal(0x24), nil
		}
		allocation := uint64(be.Uint16(cdb[3:5]))
		if cdb[1] == 0 {
			if cdb[2] != 0 {
				return illegal(0x24), nil
			}
			p := make([]byte, 36)
			if c.optical {
				p[0], p[1] = 5, 0x80 // CD/DVD device with removable media
			}
			p[2] = 5
			p[3] = 2
			p[4] = 31 // SPC-3, no command queueing advertised
			// Azure's SCSI disk and optical identity, with a local synthetic
			// serial: https://learn.microsoft.com/en-us/troubleshoot/azure/virtual-machines/linux/troubleshoot-device-names-problems
			copy(p[8:16], "Msft    ")
			if c.optical {
				copy(p[16:32], "Virtual CD/ROM  ")
			} else {
				copy(p[16:32], "Virtual Disk    ")
			}
			copy(p[32:], "1.0 ")
			return input(p, allocation)
		}
		var body []byte
		switch cdb[2] {
		case 0:
			body = []byte{0, 0x80, 0x83}
			if c.discarder() != nil {
				body = append(body, 0xb0, 0xb2)
			}
		case 0xb0:
			if c.discarder() == nil {
				return illegal(0x24), nil
			}
			body = make([]byte, 60)
			be.PutUint32(body[16:20], uint32(maxUnmapBytes/c.blockSize))
			be.PutUint32(body[20:24], maxUnmapDescriptors)
		case 0xb2:
			if c.discarder() == nil {
				return illegal(0x24), nil
			}
			body = []byte{0, 0x84, 2, 0} // UNMAP, read-zero, thin provisioning
		case 0x80:
			body = []byte(c.serial)
		case 0x83:
			id := []byte("Msft    " + c.serial)
			body = append([]byte{2, 1, 0, byte(len(id))}, id...) // ASCII T10 vendor ID, LUN association
		default:
			return illegal(0x24), nil
		}
		p := make([]byte, 4+len(body))
		if c.optical {
			p[0] = 5
		}
		p[1] = cdb[2]
		be.PutUint16(p[2:4], uint16(len(body)))
		copy(p[4:], body)
		return input(p, allocation)
	case 0x25: // READ CAPACITY(10), PMI=0
		if !zero(cdb[1:9]) {
			return illegal(0x24), nil
		}
		p := make([]byte, 8)
		be.PutUint32(p[:4], uint32(min(uint64(c.state.Capacity/c.blockSize-1), uint64(0xffffffff))))
		be.PutUint32(p[4:], uint32(c.blockSize))
		return input(p, 8)
	case 0x9e: // READ CAPACITY(16)
		if cdb[1] != 0x10 || !zero(cdb[2:10]) || cdb[14] != 0 {
			return illegal(0x24), nil
		}
		p := make([]byte, 32)
		be.PutUint64(p[:8], uint64(c.state.Capacity/c.blockSize-1))
		be.PutUint32(p[8:12], uint32(c.blockSize))
		if c.discarder() != nil {
			p[14] = 0xc0 // LBPME and LBPRZ
		}
		return input(p, uint64(be.Uint32(cdb[10:14])))
	case 0x42: // UNMAP
		d := c.discarder()
		if d == nil {
			return illegal(0x20), nil
		}
		if !zero(cdb[1:7]) || int(be.Uint16(cdb[7:9])) != transfer || (transfer != 0 && direction != DataWrite) {
			return illegal(0x24), nil
		}
		if transfer == 0 {
			return scsiResult{}, nil
		}
		if transfer < 8 || (transfer-8)%16 != 0 || (transfer-8)/16 > maxUnmapDescriptors {
			return illegal(0x26), nil
		}
		p := make([]byte, transfer)
		n, err := data.ReadAt(p, 0)
		if err != nil || n != len(p) {
			return scsiResult{}, fmt.Errorf("guest DMA read: %d/%d: %v", n, len(p), err)
		}
		if int(be.Uint16(p[:2])) != transfer-2 || int(be.Uint16(p[2:4])) != transfer-8 || !zero(p[4:8]) {
			return illegal(0x26), nil
		}
		capacity := uint64(c.state.Capacity / c.blockSize)
		limit := uint64(maxUnmapBytes / c.blockSize)
		var total uint64
		// Validate the entire list before touching the backing store. Backend
		// failures can still leave earlier, already completed ranges discarded.
		for off := 8; off < len(p); off += 16 {
			lba, blocks := be.Uint64(p[off:off+8]), uint64(be.Uint32(p[off+8:off+12]))
			if !zero(p[off+12:off+16]) || blocks > limit-total {
				return illegal(0x26), nil
			}
			total += blocks
			if blocks != 0 && (lba >= capacity || blocks > capacity-lba) {
				return illegal(0x21), nil
			}
		}
		for off := 8; off < len(p); off += 16 {
			lba, blocks := be.Uint64(p[off:off+8]), uint64(be.Uint32(p[off+8:off+12]))
			if blocks != 0 {
				if err := d.Discard(int64(lba)*c.blockSize, int64(blocks)*c.blockSize); err != nil {
					return scsiResult{key: 3, asc: 0x0c}, nil // write error
				}
			}
		}
		return scsiResult{}, nil
	case 0xa0: // REPORT LUNS, one flat-space LUN 0
		if cdb[1] != 0 || cdb[2] > 2 || !zero(cdb[3:6]) || cdb[10] != 0 {
			return illegal(0x24), nil
		}
		allocation := uint64(be.Uint32(cdb[6:10]))
		// MSVM firmware 6.0 leaves REPORT LUNS allocation length zero
		// and supplies the buffer length solely in the VSTOR request.
		if allocation == 0 && c.state.Version == FirmwareProtocolVersion {
			allocation = uint64(transfer)
		}
		if allocation < 16 {
			return illegal(0x24), nil
		}
		p := make([]byte, 16)
		if cdb[2] != 1 {
			be.PutUint32(p[:4], 8)
		} else {
			p = p[:8]
		} // no well-known LUNs
		return input(p, allocation)
	case 0x1a, 0x5a: // MODE SENSE, caching, control and informational exceptions
		pageCode := cdb[2] & 0x3f
		pageControl := cdb[2] >> 6
		if cdb[1] & ^byte(8) != 0 ||
			(pageCode != 8 && pageCode != 0x0a && pageCode != 0x1c && pageCode != 0x3f) || cdb[3] != 0 {
			return illegal(0x24), nil
		}
		header := 4
		allocation := uint64(cdb[4])
		if op == 0x5a {
			if !zero(cdb[4:7]) {
				return illegal(0x24), nil
			}
			header = 8
			allocation = uint64(be.Uint16(cdb[7:9]))
		}
		// No MODE SELECT or persistent mode pages are implemented. Default
		// settings match current settings; the changeable mask is all zero.
		// Page control semantics: https://www.seagate.com/files/staticfiles/support/docs/manual/Interface%20manuals/100293068m.pdf
		if pageControl == 3 {
			return illegal(0x39), nil // saving parameters not supported
		}
		blockDesc := 0
		if cdb[1]&8 == 0 {
			blockDesc = 8
		}
		var pages []byte
		if pageCode == 8 || pageCode == 0x3f {
			cache := make([]byte, 20)
			cache[0], cache[1] = 8, 18
			if !c.state.ReadOnly && pageControl != 1 {
				cache[2] = 4 // WCE; Sync and FUA supported
			}
			pages = append(pages, cache...)
		}
		if pageCode == 0x0a || pageCode == 0x3f {
			// Fixed-format sense and default task handling. Control-page
			// layout: https://www.seagate.com/files/staticfiles/support/docs/manual/Interface%20manuals/100293068j.pdf
			control := make([]byte, 12)
			control[0], control[1] = 0x0a, 0x0a
			pages = append(pages, control...)
		}
		if pageCode == 0x1c || pageCode == 0x3f {
			// The virtual disk has no failure-prediction or warning source.
			// DEXCPT disables informational-exception reporting. No fields
			// are changeable; MODE SELECT is not supported.
			// Layout: https://www.nvmexpress.org/wp-content/uploads/NVM_Express_-_SCSI_Translation_Reference-1_3_20140923_Gold.pdf
			info := make([]byte, 12)
			info[0], info[1] = 0x1c, 10
			if pageControl != 1 {
				info[2] = 8
			}
			pages = append(pages, info...)
		}
		p := make([]byte, header+blockDesc+len(pages))
		if op == 0x1a {
			p[0] = byte(len(p) - 1)
			p[3] = byte(blockDesc)
			if c.state.ReadOnly {
				p[2] = 0x80
			}
		} else {
			be.PutUint16(p[:2], uint16(len(p)-2))
			be.PutUint16(p[6:8], uint16(blockDesc))
			if c.state.ReadOnly {
				p[3] = 0x80
			}
		}
		if blockDesc != 0 {
			p[header+5] = byte(c.blockSize >> 16)
			p[header+6] = byte(c.blockSize >> 8)
			p[header+7] = byte(c.blockSize)
		} // unspecified block count, configured block size
		copy(p[header+blockDesc:], pages)
		return input(p, allocation)
	case 0x35, 0x91: // SYNCHRONIZE CACHE (no IMMED)
		if cdb[1] != 0 {
			return illegal(0x24), nil
		}
		// Range is permitted: flushing the whole disk is a stronger guarantee.
		if (op == 0x35 && cdb[6] != 0) || (op == 0x91 && cdb[14] != 0) {
			return illegal(0x24), nil
		}
		if transfer != 0 {
			return illegal(0x24), nil
		}
		if err := c.disk.Sync(); err != nil {
			return scsiResult{key: 4, asc: 0x44}, nil
		}
		c.state.Flushes++
		return scsiResult{}, nil
	case 0x1b: // START STOP; attached fixed media remains ready
		if !zero(cdb[1:4]) || cdb[4] & ^byte(3) != 0 || transfer != 0 {
			return illegal(0x24), nil
		}
		if cdb[4]&2 != 0 {
			if !c.optical {
				return illegal(0x24), nil
			}
			if cdb[4]&1 == 0 {
				return illegal(0x53), nil // MEDIA LOAD OR EJECT FAILED
			}
			// The immutable provisioning disc is already loaded.
		}
		return noData()
	case 0x1e: // PREVENT ALLOW; nonremovable disk
		if !zero(cdb[1:4]) || cdb[4] > 1 {
			return illegal(0x24), nil
		}
		return noData()
	case 0x51: // READ DISC INFORMATION, standard CD-ROM information.
		if !c.optical {
			return illegal(0x20), nil
		}
		if !zero(cdb[1:7]) {
			return illegal(0x24), nil
		}
		// Fixed CD-ROM, one finalized session and one data track. The
		// first two bytes exclude themselves from the response length.
		// https://www.13thmonkey.org/documentation/SCSI/x3_304_1997.pdf
		p := make([]byte, 34)
		be.PutUint16(p[:2], uint16(len(p)-2))
		p[2], p[3], p[4], p[5], p[6] = 0x0e, 1, 1, 1, 1
		for _, i := range []int{17, 18, 19, 21, 22, 23} {
			p[i] = 0xff // no next lead-in or writable lead-out on a finalized disc
		}
		allocation := uint64(be.Uint16(cdb[7:9]))
		if allocation == 0 && transfer == 0 {
			return noData()
		}
		return input(p, allocation)
	case 0x52: // READ TRACK INFORMATION, one fixed CD-ROM data track.
		if !c.optical {
			return illegal(0x20), nil
		}
		if cdb[1]&^byte(1) != 0 || cdb[6] != 0 {
			return illegal(0x24), nil
		}
		blocks := uint64(c.state.Capacity / c.blockSize)
		address := uint64(be.Uint32(cdb[2:6]))
		if cdb[1]&1 != 0 {
			if address != 1 { // This finalized disc has no invisible track.
				return illegal(0x24), nil
			}
		} else if address >= blocks {
			return illegal(0x21), nil
		}
		// MMC track information for one non-writable Mode 1 data track.
		// NWA_V is clear and the track starts at LBA zero.
		// https://www.13thmonkey.org/documentation/SCSI/x3_304_1997.pdf
		p := make([]byte, 28)
		be.PutUint16(p[:2], uint16(len(p)-2))
		p[2], p[3], p[5], p[6] = 1, 1, 4, 1
		be.PutUint32(p[24:28], uint32(min(blocks, uint64(0xffffffff))))
		allocation := uint64(be.Uint16(cdb[7:9]))
		if allocation == 0 && transfer == 0 {
			return noData()
		}
		return input(p, allocation)
	case 0x43: // READ TOC, one data track and lead-out.
		if !c.optical || cdb[1]&^byte(2) != 0 || cdb[2] > 1 || !zero(cdb[3:6]) ||
			(legacySession && cdb[2] != 0) {
			return illegal(0x24), nil
		}
		address := func(p []byte, lba uint64) bool {
			if cdb[1]&2 == 0 {
				be.PutUint32(p, uint32(min(lba, uint64(0xffffffff))))
				return true
			}
			// CD addresses include the 150-frame lead-in offset.
			frames := lba + 150
			if frames >= 256*60*75 {
				return false
			}
			p[0], p[1], p[2], p[3] = 0, byte(frames/(60*75)), byte(frames/75%60), byte(frames%75)
			return true
		}
		// Format 1 and the legacy control-byte form return the first track of
		// the last completed session, not the complete formatted TOC.
		// https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddcdrm/ns-ntddcdrm-_cdrom_toc_session_data
		// NetBSD cdreadmsaddr uses the legacy control byte for this query:
		// https://raw.githubusercontent.com/NetBSD/src/trunk/sys/dev/scsipi/cd.c
		if cdb[2] == 1 || legacySession {
			if cdb[6] != 0 {
				return illegal(0x24), nil
			}
			p := []byte{0, 10, 1, 1, 0, 0x14, 1, 0, 0, 0, 0, 0}
			address(p[8:12], 0)
			return input(p, uint64(be.Uint16(cdb[7:9])))
		}
		if cdb[6] != 0 && cdb[6] != 1 && cdb[6] != 0xaa {
			return illegal(0x24), nil
		}
		p := make([]byte, 20)
		be.PutUint16(p[:2], 18)
		p[2], p[3] = 1, 1
		p[5], p[6] = 0x14, 1
		p[13], p[14] = 0x14, 0xaa
		if !address(p[8:12], 0) || !address(p[16:20], uint64(c.state.Capacity/c.blockSize)) {
			return illegal(0x24), nil
		}
		if cdb[6] == 0xaa {
			copy(p[4:12], p[12:20])
			p = p[:12]
			be.PutUint16(p[:2], 10)
		}
		return input(p, uint64(be.Uint16(cdb[7:9])))
	case 0x46: // GET CONFIGURATION, CD-ROM profile-list subset.
		if !c.optical || cdb[1]&^byte(3) != 0 || cdb[1] == 3 || !zero(cdb[4:7]) {
			return illegal(0x24), nil
		}
		// The attached image is always a read-only CD-ROM. Report only the
		// profile-list feature; other multimedia features are not modelled.
		// https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddmmc/ns-ntddmmc-_get_configuration_header
		// https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddmmc/ns-ntddmmc-_feature_header
		// https://learn.microsoft.com/en-us/windows/win32/api/imapi2/ne-imapi2-imapi_profile_type
		p := make([]byte, 8, 16)
		be.PutUint16(p[6:8], 8)
		start := be.Uint16(cdb[2:4])
		if start == 0 {
			p = append(p, 0, 0, 3, 4, 0, 8, 1, 0)
		}
		be.PutUint32(p[:4], uint32(len(p)-4))
		allocation := uint64(be.Uint16(cdb[7:9]))
		if allocation == 0 && transfer == 0 {
			return noData()
		}
		return input(p, allocation)
	case 0x4a: // GET EVENT STATUS NOTIFICATION, polled media state.
		if !c.optical || cdb[1] != 1 || !zero(cdb[2:4]) || !zero(cdb[5:7]) {
			return illegal(0x24), nil
		}
		if cdb[4]&0x10 == 0 {
			// No supported class was requested.
			return input([]byte{0, 2, 0x80, 0x10}, uint64(be.Uint16(cdb[7:9])))
		}
		// Media present, tray closed, no change event. This device does not
		// implement insertion, removal or asynchronous notification.
		return input([]byte{0, 6, 4, 0x10, 0, 2, 0, 0}, uint64(be.Uint16(cdb[7:9])))
	default:
		return illegal(0x20), nil
	}
}

func (c *Controller) readWrite(cdb []byte, direction byte, transfer int, data Buffer) (scsiResult, error) {
	write := cdb[0] == 0x0a || cdb[0] == 0x2a || cdb[0] == 0x8a || cdb[0] == 0xaa
	// A zero-length request has no data phase, so guests may use the
	// no-direction SRB value. The CDB block count is checked below; READ/WRITE
	// (6) still interprets a zero count as 256 blocks.
	noDataDirection := transfer == 0 && direction == DataUnknown
	if !noDataDirection && ((write && direction != DataWrite) || (!write && direction != DataRead)) {
		return illegal(0x24), nil
	}
	var lba, blocks uint64
	fua := false
	switch len(cdb) {
	case 6:
		if cdb[1]&0xe0 != 0 {
			return illegal(0x24), nil
		}
		lba = uint64(cdb[1])<<16 | uint64(cdb[2])<<8 | uint64(cdb[3])
		blocks = uint64(cdb[4])
		if blocks == 0 {
			blocks = 256
		}
	case 10:
		if cdb[1] & ^byte(0x18) != 0 || cdb[6] != 0 {
			return illegal(0x24), nil
		}
		lba = uint64(be.Uint32(cdb[2:6]))
		blocks = uint64(be.Uint16(cdb[7:9]))
		fua = cdb[1]&8 != 0
	case 16:
		if cdb[1] & ^byte(0x18) != 0 || cdb[14] != 0 {
			return illegal(0x24), nil
		}
		lba = be.Uint64(cdb[2:10])
		blocks = uint64(be.Uint32(cdb[10:14]))
		fua = cdb[1]&8 != 0
	case 12:
		if cdb[1] & ^byte(0x18) != 0 || cdb[10] != 0 {
			return illegal(0x24), nil
		}
		lba = uint64(be.Uint32(cdb[2:6]))
		blocks = uint64(be.Uint32(cdb[6:10]))
		fua = cdb[1]&8 != 0
	}
	blockSize := uint64(c.blockSize)
	capacity := uint64(c.state.Capacity / c.blockSize)
	if blocks > MaxTransfer/blockSize || blocks*blockSize != uint64(transfer) {
		return illegal(0x24), nil
	}
	if lba > capacity || blocks > capacity-lba {
		return illegal(0x21), nil
	}
	if write && c.state.ReadOnly {
		return scsiResult{key: 7, asc: 0x27}, nil
	}
	if blocks == 0 {
		return scsiResult{}, nil
	}
	p := make([]byte, transfer)
	offset := int64(lba * blockSize)
	if write {
		n, err := data.ReadAt(p, 0)
		if err != nil || n != len(p) {
			return scsiResult{}, fmt.Errorf("guest DMA read: %d/%d: %v", n, len(p), err)
		}
		n, err = c.disk.WriteAt(p, offset)
		if err != nil || n != len(p) {
			return scsiResult{key: 3, asc: 0x0c}, nil
		}
		c.state.Writes++
		c.state.BytesWritten += uint64(n)
		if fua {
			if err := c.disk.Sync(); err != nil {
				return scsiResult{key: 4, asc: 0x44}, nil
			}
			c.state.Flushes++
		}
	} else {
		n, err := c.disk.ReadAt(p, offset)
		if err != nil || n != len(p) {
			return scsiResult{key: 3, asc: 0x11}, nil
		}
		n, err = data.WriteAt(p, 0)
		if err != nil || n != len(p) {
			return scsiResult{}, fmt.Errorf("guest DMA write: %d/%d: %v", n, len(p), err)
		}
		c.state.Reads++
		c.state.BytesRead += uint64(n)
	}
	return scsiResult{}, nil
}
func zero(p []byte) bool {
	for _, b := range p {
		if b != 0 {
			return false
		}
	}
	return true
}
