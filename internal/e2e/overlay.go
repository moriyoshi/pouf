// SPDX-License-Identifier: MIT OR Apache-2.0

package e2e

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"

	"go.starlark.net/starlark"

	"pouf/internal/network"
	"pouf/internal/qemu"
	"pouf/internal/vmcli"
)

// reservedNames cannot name an instance: the overlay owns these DNS names.
var reservedNames = map[string]bool{"gateway": true, "guest": true, "metadata": true}

// overlayValue is an in-process overlay network (network.Fabric).
type overlayValue struct {
	userValue
	h        *Harness
	name     string
	provider string
	egress   string
	dir      string // <scenario>/overlays/<name>
	trace    string // egress.jsonl path; empty when egress is denied
	fabric   *network.Fabric
	traceF   *os.File
	attacher qemu.NetworkAttacher
	closed   bool
}

// bOverlay implements overlay(name, provider, egress, egress_allow,
// egress_dns, mtu, subnet). An empty subnet keeps the default 10.0.2.0/24.
func (h *Harness) bOverlay(args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var name, provider, egress, subnetS string
	egress = "denied"
	var allowV, dnsV starlark.Value
	var mtu int
	if err := starlark.UnpackArgs("overlay", args, kwargs, "name", &name, "provider", &provider, "egress?", &egress, "egress_allow?", &allowV, "egress_dns?", &dnsV, "mtu?", &mtu, "subnet?", &subnetS); err != nil {
		return nil, err
	}
	var subnet netip.Prefix
	if subnetS != "" {
		var err error
		if subnet, err = netip.ParsePrefix(subnetS); err != nil {
			return nil, fmt.Errorf("overlay: subnet %q must be an IPv4 CIDR such as 172.31.16.0/20", subnetS)
		}
	}
	allow, err := strSlice("overlay: egress_allow", allowV)
	if err != nil {
		return nil, err
	}
	dns, err := strSlice("overlay: egress_dns", dnsV)
	if err != nil {
		return nil, err
	}
	if !qemu.ValidOverlayName(name) {
		return nil, fmt.Errorf("overlay: name %q must be a lowercase DNS label", name)
	}
	for _, o := range h.overlays {
		if o.name == name {
			return nil, fmt.Errorf("overlay: duplicate overlay name %q", name)
		}
	}
	switch provider {
	case "ec2", "gce", "azure", "none":
	default:
		return nil, fmt.Errorf("overlay: provider %q must be ec2, gce, azure or none", provider)
	}
	if mtu != 0 && (mtu < 68 || mtu > network.MaxMTU) {
		return nil, fmt.Errorf("overlay: mtu must be 0 or between 68 and %d", network.MaxMTU)
	}
	egressCfg, err := vmcli.EgressOptions(egress, allow, dns)
	if err != nil {
		return nil, fmt.Errorf("overlay: %w", err)
	}
	if egressCfg != nil && !h.opts.AllowInternet {
		return nil, errors.New(`overlay: egress "public" contacts real networks; pass --allow-internet to pouf-e2e to permit it`)
	}
	o := &overlayValue{userValue: userValue{"overlay"}, h: h, name: name, provider: provider, egress: egress, dir: filepath.Join(h.opts.Dir, "overlays", name)}
	if err := os.MkdirAll(o.dir, 0o755); err != nil {
		return nil, err
	}
	if egressCfg != nil {
		o.trace = filepath.Join(o.dir, "egress.jsonl")
		f, err := os.OpenFile(o.trace, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err != nil {
			return nil, fmt.Errorf("overlay: create egress trace: %w", err)
		}
		o.traceF = f
		egressCfg.Trace = f
	}
	fcfg := vmcli.OverlayFabricConfig(name, provider, uint16(mtu), egressCfg)
	fcfg.Subnet = subnet
	fabric, err := network.NewFabric(h.ctx, fcfg)
	if err != nil {
		if o.traceF != nil {
			o.traceF.Close()
		}
		return nil, fmt.Errorf("overlay: %w", err)
	}
	o.fabric = fabric
	o.attacher = qemu.FabricAttacher(fabric)
	h.overlays = append(h.overlays, o)
	return o, nil
}

func (o *overlayValue) String() string { return "overlay(" + o.name + ")" }

func (o *overlayValue) AttrNames() []string {
	return []string{"name", "provider", "egress", "subnet", "gateway", "snapshot", "trace", "dir"}
}

func (o *overlayValue) Attr(name string) (starlark.Value, error) {
	switch name {
	case "name":
		return starlark.String(o.name), nil
	case "provider":
		return starlark.String(o.provider), nil
	case "egress":
		return starlark.String(o.egress), nil
	case "subnet":
		return starlark.String(o.fabric.Subnet().String()), nil
	case "gateway":
		return starlark.String(o.fabric.Gateway().String()), nil
	case "dir":
		return starlark.String(o.dir), nil
	case "trace":
		return builtin("overlay.trace", o.bTrace), nil
	case "snapshot":
		return builtin("overlay.snapshot", o.bSnapshot), nil
	}
	return nil, nil
}

// bTrace implements overlay.trace(): the egress.jsonl records written so far.
func (o *overlayValue) bTrace(args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	if err := starlark.UnpackArgs("overlay.trace", args, kwargs); err != nil {
		return nil, err
	}
	recs, err := readJSONLines(o.trace)
	if err != nil {
		return nil, fmt.Errorf("overlay.trace: %w", err)
	}
	return starlark.NewList(recs), nil
}

// bSnapshot implements overlay.snapshot(): the fabric snapshot as a dict.
func (o *overlayValue) bSnapshot(args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	if err := starlark.UnpackArgs("overlay.snapshot", args, kwargs); err != nil {
		return nil, err
	}
	return marshalToStar(o.fabric.Snapshot())
}

// readJSONLines decodes a JSON-lines file into dicts. A missing file or an
// empty path is an empty list; an unterminated last line (a record still
// being written) is ignored.
func readJSONLines(path string) ([]starlark.Value, error) {
	if path == "" {
		return nil, nil
	}
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if i := bytes.LastIndexByte(data, '\n'); i < 0 {
		return nil, nil
	} else {
		data = data[:i+1]
	}
	var out []starlark.Value
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 64<<10), 4<<20)
	for n := 1; sc.Scan(); n++ {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		v, err := jsonToStar(line)
		if err != nil {
			return nil, fmt.Errorf("%s:%d: %w", path, n, err)
		}
		out = append(out, v)
	}
	return out, sc.Err()
}

// close writes overlay.json with the final fabric snapshot and releases the
// fabric and the trace file. VMs must already be stopped.
func (o *overlayValue) close() error {
	if o.closed {
		return nil
	}
	o.closed = true
	snap := o.fabric.Snapshot()
	o.fabric.Close()
	var errs []error
	if o.traceF != nil {
		errs = append(errs, o.traceF.Close())
	}
	data, err := json.MarshalIndent(snap, "", "  ")
	if err == nil {
		err = os.WriteFile(filepath.Join(o.dir, "overlay.json"), append(data, '\n'), 0o644)
	}
	errs = append(errs, err)
	return errors.Join(errs...)
}
