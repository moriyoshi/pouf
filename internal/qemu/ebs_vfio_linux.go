// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build linux

package qemu

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"syscall"

	"pouf/internal/hyperv/storvsp"
	"pouf/internal/nitro/ebsvfio"
	"pouf/internal/nitro/nvme"
	"pouf/internal/vfiouser"
)

type ebsDiscardFile struct {
	*os.File
	supported bool
}

func (f *ebsDiscardFile) DiscardSupported() bool { return f.supported }
func (f *ebsDiscardFile) Discard(offset, length int64) error {
	if !f.supported || offset < 0 || length <= 0 {
		return syscall.EINVAL
	}
	return syscall.Fallocate(int(f.Fd()), 0x01|0x02, offset, length) // KEEP_SIZE | PUNCH_HOLE
}

type ebsVFIOEndpoint struct {
	cancel     context.CancelFunc
	listener   *net.UnixListener
	done       chan struct{}
	errors     chan error
	closeExtra func()
	// Shared only with a fail-stop endpoint supervised by the same process fence.
	mediatedWriter *vfiouser.QTestMemoryWriter
}

func startEBSVFIO(ctx context.Context, dir, path, volumeID string, onCommand func(byte, uint32, uint64), onComplete func(uint16, byte, uint32, uint64, uint16)) (*ebsVFIOEndpoint, error) {
	return startNVMeVFIO(ctx, dir, path, "ebs-vfio.sock", nvme.Identity{VolumeID: volumeID, DeviceName: "sda1", BlockSize: 512}, onCommand, onComplete)
}

func startGCENVMeVFIO(ctx context.Context, dir, path, deviceName string) (*ebsVFIOEndpoint, error) {
	return startNVMeVFIO(ctx, dir, path, "gce-nvme-vfio.sock", nvme.Identity{Provider: nvme.GCE, DeviceName: deviceName, BlockSize: 512}, nil, nil)
}

func startNVMeVFIO(ctx context.Context, dir, path, socketName string, identity nvme.Identity, onCommand func(byte, uint32, uint64), onComplete func(uint16, byte, uint32, uint64, uint16)) (*ebsVFIOEndpoint, error) {
	disk, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		return nil, err
	}
	st, err := disk.Stat()
	if err != nil {
		disk.Close()
		return nil, err
	}
	identity.CapacityBytes = uint64(st.Size())
	if !st.Mode().IsRegular() || identity.Validate() != nil {
		disk.Close()
		return nil, errors.New("invalid independent NVMe disk")
	}
	supported, err := storvsp.ProbeDiscard(filepath.Dir(path))
	if err != nil {
		disk.Close()
		return nil, fmt.Errorf("NVMe discard probe: %w", err)
	}
	backend := &ebsDiscardFile{File: disk, supported: supported}
	ctx, cancel := context.WithCancel(ctx)
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: filepath.Join(dir, socketName), Net: "unix"})
	if err != nil {
		cancel()
		disk.Close()
		return nil, err
	}
	e := &ebsVFIOEndpoint{cancel: cancel, listener: listener, done: make(chan struct{}), errors: make(chan error, 1)}
	go func() {
		defer close(e.done)
		defer disk.Close()
		conn, err := listener.AcceptUnix()
		if err == nil {
			peer, peerErr := vfiouser.NewPeer(conn)
			if peerErr != nil {
				_ = conn.Close()
				err = peerErr
			} else {
				if onCommand == nil && onComplete == nil {
					err = ebsvfio.Serve(ctx, peer, backend, identity)
				} else {
					err = ebsvfio.ServeWithTrace(ctx, peer, backend, identity, func(event ebsvfio.TraceEvent) {
						if event.Command == 0x100 && onCommand != nil {
							onCommand(byte(event.Offset), event.Width, event.Value)
						} else if event.Command == 0x102 && onComplete != nil {
							onComplete(uint16(event.Width), byte(event.Offset), event.Region, event.Value, uint16(event.Errno))
						}
					})
				}
			}
		}
		if ctx.Err() == nil {
			if err == nil {
				err = fmt.Errorf("NVMe %w", errVFIOUserDisconnected)
			}
			e.errors <- fmt.Errorf("NVMe vfio-user endpoint: %w", err)
		}
	}()
	return e, nil
}
func (e *ebsVFIOEndpoint) Errors() <-chan error { return e.errors }
func (e *ebsVFIOEndpoint) Close() {
	e.cancel()
	_ = e.listener.Close()
	if e.closeExtra != nil {
		e.closeExtra()
	}
	<-e.done
}

// startGCENVMeMediated attaches the experimental TCG-only endpoint. QEMU
// connects to a qtest listener whose writer may also be shared with the NIC.
func startGCENVMeMediated(ctx context.Context, dir, path, deviceName string, stopGuest func()) (*ebsVFIOEndpoint, error) {
	return startNVMeMediated(ctx, dir, path, "gce-nvme-vfio.sock", "gce-nvme-qtest.sock", nvme.Identity{Provider: nvme.GCE, DeviceName: deviceName, BlockSize: 512}, stopGuest)
}
func startEBSMediated(ctx context.Context, dir, path, volumeID string, stopGuest func()) (*ebsVFIOEndpoint, error) {
	return startNVMeMediated(ctx, dir, path, "ebs-vfio.sock", "ebs-qtest.sock", nvme.Identity{VolumeID: volumeID, DeviceName: "sda1", BlockSize: 512}, stopGuest)
}
func startNVMeMediated(ctx context.Context, dir, path, socketName, qtestName string, identity nvme.Identity, stopGuest func()) (*ebsVFIOEndpoint, error) {
	if stopGuest == nil {
		return nil, errors.New("mediated NVMe requires guest process supervision")
	}
	disk, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		return nil, err
	}
	st, err := disk.Stat()
	if err != nil {
		disk.Close()
		return nil, err
	}
	identity.CapacityBytes = uint64(st.Size())
	if !st.Mode().IsRegular() || identity.Validate() != nil {
		disk.Close()
		return nil, errors.New("invalid independent NVMe disk")
	}
	supported, err := storvsp.ProbeDiscard(filepath.Dir(path))
	if err != nil {
		disk.Close()
		return nil, fmt.Errorf("NVMe discard probe: %w", err)
	}
	backend := &ebsDiscardFile{File: disk, supported: supported}
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: filepath.Join(dir, socketName), Net: "unix"})
	if err != nil {
		disk.Close()
		return nil, err
	}
	qtListener, err := net.ListenUnix("unix", &net.UnixAddr{Name: filepath.Join(dir, qtestName), Net: "unix"})
	if err != nil {
		listener.Close()
		disk.Close()
		return nil, err
	}
	client, proxy := net.Pipe()
	writer, err := vfiouser.NewQTestMemoryWriter(client)
	if err != nil {
		client.Close()
		proxy.Close()
		qtListener.Close()
		listener.Close()
		disk.Close()
		return nil, err
	}
	ctx, cancel := context.WithCancel(ctx)
	proxyDone := make(chan struct{})
	go func() {
		defer close(proxyDone)
		defer proxy.Close()
		qt, err := qtListener.AcceptUnix()
		if err != nil {
			return
		}
		defer qt.Close()
		upstreamDone := make(chan struct{})
		go func() { _, _ = io.Copy(qt, proxy); _ = qt.Close(); close(upstreamDone) }()
		_, _ = io.Copy(proxy, qt)
		_ = proxy.Close()
		<-upstreamDone
	}()
	e := &ebsVFIOEndpoint{cancel: cancel, listener: listener, done: make(chan struct{}), errors: make(chan error, 1)}
	e.mediatedWriter = writer
	e.closeExtra = func() { _ = qtListener.Close(); _ = writer.Close(); _ = proxy.Close(); <-proxyDone }
	go func() {
		defer close(e.done)
		defer disk.Close()
		conn, err := listener.AcceptUnix()
		if err == nil {
			peer, peerErr := vfiouser.NewPeer(conn)
			if peerErr != nil {
				_ = conn.Close()
				err = peerErr
			} else {
				// The runner's fixed virt/q35 machines do not create an IOMMU.
				err = ebsvfio.ServeMediated(ctx, peer, backend, identity, ebsvfio.MediatedOptions{
					Writer: writer, Translate: func(address uint64, _ int) (uint64, error) { return address, nil }, StopGuest: stopGuest,
				})
			}
		}
		if ctx.Err() == nil {
			if err == nil {
				err = fmt.Errorf("NVMe %w", errVFIOUserDisconnected)
			}
			e.errors <- fmt.Errorf("mediated NVMe endpoint: %w", err)
		}
	}()
	return e, nil
}
