// SPDX-License-Identifier: MIT OR Apache-2.0

package e2e

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	"go.starlark.net/starlark"
	"golang.org/x/crypto/ssh"

	"pouf/internal/cliconfig"
	"pouf/internal/qemu"
	"pouf/internal/report"
	"pouf/internal/vmcli"
)

type vmState int

const (
	vmDefined vmState = iota
	vmRunning         // ready and held; sh is valid
	vmStopped         // the run finished (after stop, run, teardown or a failed start)
)

// vmValue is a VM definition and, once started, its run. The Starlark thread
// is the only writer of state; the run goroutine writes held, rep and runErr
// before closing ready or done, which the thread reads after receiving.
type vmValue struct {
	userValue
	h         *Harness
	name      string
	imagePath string
	ov        *overlayValue
	inv       *vmcli.Invocation
	outRoot   string // <scenario>/vms/<name>; the run directory is a child
	state     vmState

	ready   chan struct{} // closed when Hold is entered
	done    chan struct{} // closed when the run has finished
	release chan struct{} // closed to let Hold return
	// releaseErr is Hold's result; it is set before release is closed.
	releaseErr error
	started    bool

	held    qemu.HeldGuest
	holdCtx context.Context
	// metadataSocket is the GCE metadata control socket; the run goroutine
	// sets it before Hold is entered.
	metadataSocket string
	rep            *report.Report
	runErr         error
	timedOut       atomic.Bool
	cancel         context.CancelFunc
}

// bVM implements vm(name, image, args, profile, config, overlay, ip).
//
// A vm on an overlay reserves its lease when it is defined: ip if given,
// otherwise the overlay's next free address. Leases therefore follow the
// definition order, whatever order the vms are started in.
func (h *Harness) bVM(args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var name, imagePath, profile, ipS string
	var argsV, configV starlark.Value
	var ovV starlark.Value = starlark.None
	if err := starlark.UnpackArgs("vm", args, kwargs, "name", &name, "image", &imagePath, "args?", &argsV, "profile?", &profile, "config?", &configV, "overlay?", &ovV, "ip?", &ipS); err != nil {
		return nil, err
	}
	vmArgs, err := strSlice("vm: args", argsV)
	if err != nil {
		return nil, err
	}
	configs, err := strSlice("vm: config", configV)
	if err != nil {
		return nil, err
	}
	var ov *overlayValue
	if ovV != starlark.None {
		var ok bool
		if ov, ok = ovV.(*overlayValue); !ok {
			return nil, fmt.Errorf("vm: overlay must be an overlay() value or None, got %s", ovV.Type())
		}
	}
	var ip netip.Addr
	if ipS != "" {
		if ov == nil {
			return nil, errors.New("vm: ip requires an overlay; pass overlay=")
		}
		var err error
		if ip, err = netip.ParseAddr(ipS); err != nil || !ip.Is4() {
			return nil, fmt.Errorf("vm: ip %q must be an IPv4 address", ipS)
		}
	}
	if !qemu.ValidOverlayName(name) {
		return nil, fmt.Errorf("vm: name %q must be a lowercase DNS label", name)
	}
	if reservedNames[name] {
		return nil, fmt.Errorf("vm: name %q is reserved", name)
	}
	for _, other := range h.vms {
		if other.name == name {
			return nil, fmt.Errorf("vm: duplicate vm name %q", name)
		}
	}
	if imagePath == "" {
		return nil, errors.New("vm: image must not be empty")
	}
	outRoot := filepath.Join(h.opts.Dir, "vms", name)
	argv := []string{"--output", outRoot}
	if ov != nil {
		argv = append(argv, "--network", "overlay:"+ov.name, "--instance-name", name)
	}
	argv = append(argv, vmArgs...)
	argv = append(argv, imagePath)
	var parseErr strings.Builder
	inv, err := vmcli.Parse("check", argv, &parseErr, cliconfig.Inputs{Files: configs, NoUserConfig: true, Profile: profile}, h.opts.Parse)
	if err != nil {
		return nil, fmt.Errorf("vm %q: %w", name, err)
	}
	if inv == nil {
		return nil, fmt.Errorf("vm %q: help is not available in a scenario", name)
	}
	cfg := inv.Opts.Config
	if inv.Opts.OutputRoot != outRoot {
		return nil, fmt.Errorf("vm %q: --output is set by the harness to %s and cannot be overridden", name, outRoot)
	}
	if ov != nil {
		if cfg.Network != "overlay" || cfg.Overlay != ov.name {
			return nil, fmt.Errorf("vm %q: --network is set by the harness to overlay:%s and cannot be overridden", name, ov.name)
		}
		if cfg.InstanceName != name {
			return nil, fmt.Errorf("vm %q: --instance-name is set by the harness and cannot be overridden", name)
		}
		if cfg.Metadata != ov.provider {
			return nil, fmt.Errorf("vm %q: metadata %q does not match overlay provider %q (pass --metadata %s)", name, cfg.Metadata, ov.provider, ov.provider)
		}
	} else if cfg.Network == "overlay" {
		return nil, fmt.Errorf("vm %q: --network overlay:%s needs an overlay() value; pass overlay=", name, cfg.Overlay)
	}
	if cfg.EgressEnabled() && !h.opts.AllowInternet {
		return nil, fmt.Errorf("vm %q: --egress public contacts real networks; pass --allow-internet to pouf-e2e to permit it", name)
	}
	if ov != nil {
		// The run attaches by instance name and gets this lease.
		if _, err := ov.fabric.Reserve(name, ip); err != nil {
			return nil, fmt.Errorf("vm %q: overlay %q: %w", name, ov.name, err)
		}
	}
	v := &vmValue{
		userValue: userValue{"vm"}, h: h, name: name, imagePath: imagePath, ov: ov, inv: inv, outRoot: outRoot,
		ready: make(chan struct{}), done: make(chan struct{}), release: make(chan struct{}),
	}
	h.vms = append(h.vms, v)
	return v, nil
}

func (v *vmValue) String() string { return "vm(" + v.name + ")" }

func (v *vmValue) AttrNames() []string {
	return []string{"name", "ip", "dir", "sh", "report", "serial", "error", "metadata_update"}
}

func (v *vmValue) Attr(name string) (starlark.Value, error) {
	switch name {
	case "name":
		return starlark.String(v.name), nil
	case "ip":
		g, err := v.guest("ip")
		if err != nil {
			return nil, err
		}
		return starlark.String(g.Network().GuestIP), nil
	case "dir":
		dir, err := v.runDir()
		if err != nil {
			return nil, err
		}
		return starlark.String(dir), nil
	case "sh":
		return builtin("vm.sh", v.bSh), nil
	case "report":
		return builtin("vm.report", v.bReport), nil
	case "serial":
		return builtin("vm.serial", v.bSerial), nil
	case "error":
		return builtin("vm.error", v.bError), nil
	case "metadata_update":
		return builtin("vm.metadata_update", v.bMetadataUpdate), nil
	}
	return nil, nil
}

// guest returns the held guest of a running VM.
func (v *vmValue) guest(what string) (qemu.HeldGuest, error) {
	switch v.state {
	case vmDefined:
		return nil, fmt.Errorf("vm %q: %s is available only between start() and stop(); the vm has not been started", v.name, what)
	case vmStopped:
		return nil, fmt.Errorf("vm %q: %s is available only between start() and stop(); the vm has been stopped", v.name, what)
	}
	select {
	case <-v.done:
		return nil, fmt.Errorf("vm %q: the guest is no longer running (its run ended: %s)", v.name, v.describe())
	default:
	}
	return v.held, nil
}

// runDir is the run directory: known once the guest is ready or the run has
// produced a report.
func (v *vmValue) runDir() (string, error) {
	if v.state == vmRunning && v.held != nil {
		return v.held.Directory(), nil
	}
	if v.state == vmStopped {
		if v.rep != nil && v.rep.Directory != "" {
			return v.rep.Directory, nil
		}
		if v.held != nil {
			return v.held.Directory(), nil
		}
		if dir := firstRunDir(v.outRoot); dir != "" {
			return dir, nil
		}
		return "", fmt.Errorf("vm %q: the run produced no run directory", v.name)
	}
	return "", fmt.Errorf("vm %q: dir is available once the vm has been started", v.name)
}

// firstRunDir finds the run-* directory below an output root.
func firstRunDir(root string) string {
	matches, _ := filepath.Glob(filepath.Join(root, "run-*"))
	if len(matches) > 0 {
		return matches[0]
	}
	return ""
}

// bSh implements vm.sh(cmd, timeout=60).
func (v *vmValue) bSh(args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var cmd string
	var timeoutV starlark.Value = starlark.MakeInt(60)
	if err := starlark.UnpackArgs("vm.sh", args, kwargs, "cmd", &cmd, "timeout?", &timeoutV); err != nil {
		return nil, err
	}
	secs, ok := starlark.AsFloat(timeoutV)
	if !ok || secs <= 0 {
		return nil, fmt.Errorf("vm.sh: timeout must be a positive number of seconds, got %s", timeoutV)
	}
	g, err := v.guest("sh()")
	if err != nil {
		return nil, err
	}
	parent := v.holdCtx
	if parent == nil {
		parent = v.h.ctx
	}
	ctx, cancel := context.WithTimeout(parent, time.Duration(secs*float64(time.Second)))
	defer cancel()
	res := g.Exec(ctx, cmd)
	if res.Err != nil {
		var exit *ssh.ExitError
		if !errors.As(res.Err, &exit) {
			if ctx.Err() != nil && parent.Err() == nil {
				return nil, fmt.Errorf("vm %q: sh(%q) timed out after %gs", v.name, cmd, secs)
			}
			return nil, fmt.Errorf("vm %q: sh(%q): %w", v.name, cmd, res.Err)
		}
	}
	d := starlark.NewDict(3)
	_ = d.SetKey(starlark.String("code"), starlark.MakeInt(res.ExitStatus))
	_ = d.SetKey(starlark.String("stdout"), starlark.String(res.Stdout))
	_ = d.SetKey(starlark.String("stderr"), starlark.String(res.Stderr))
	return d, nil
}

// bReport implements vm.report(): report.json as a dict, valid once the run
// has finished (after stop or run).
func (v *vmValue) bReport(args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	if err := starlark.UnpackArgs("vm.report", args, kwargs); err != nil {
		return nil, err
	}
	if v.state != vmStopped {
		return nil, fmt.Errorf("vm %q: report() is available after stop() or run()", v.name)
	}
	dir, err := v.runDir()
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(filepath.Join(dir, "report.json"))
	if err != nil {
		return nil, fmt.Errorf("vm %q: report(): %w", v.name, err)
	}
	return jsonToStar(data)
}

// maxSerialBytes bounds what serial() returns: the tail of the log.
const maxSerialBytes = 4 << 20

// bSerial implements vm.serial(): the text of serial.log (its last 4 MiB).
func (v *vmValue) bSerial(args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	if err := starlark.UnpackArgs("vm.serial", args, kwargs); err != nil {
		return nil, err
	}
	dir, err := v.runDir()
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(filepath.Join(dir, "serial.log"))
	if err != nil {
		return nil, fmt.Errorf("vm %q: serial(): %w", v.name, err)
	}
	if len(data) > maxSerialBytes {
		data = data[len(data)-maxSerialBytes:]
	}
	return starlark.String(data), nil
}

// bError implements vm.error(): the run's error text, or None if the run
// returned no error. Valid once the run has finished. A failed report usually
// comes with an error; the report says which checks failed.
func (v *vmValue) bError(args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	if err := starlark.UnpackArgs("vm.error", args, kwargs); err != nil {
		return nil, err
	}
	if v.state != vmStopped {
		return nil, fmt.Errorf("vm %q: error() is available after stop() or run()", v.name)
	}
	if v.runErr == nil {
		return starlark.None, nil
	}
	return starlark.String(v.runErr.Error()), nil
}

// launch starts the run in the background. With hold, the run's context ends
// after the invocation's timeout unless the guest becomes ready first; a
// ready guest is bounded by the harness's hold limit instead. Without hold
// (run()), the timeout bounds the whole run, as for pouf check.
func (v *vmValue) launch(hold bool) {
	h := v.h
	ctx, cancel := context.WithCancel(h.ctx)
	v.cancel = cancel
	timer := time.AfterFunc(v.inv.Timeout, func() { v.timedOut.Store(true); cancel() })
	go func() {
		defer close(v.done)
		defer cancel()
		defer timer.Stop()
		info, err := h.opts.Inspect(ctx, v.inv.Image)
		if err != nil {
			v.runErr = fmt.Errorf("inspect image: %w", err)
			return
		}
		opts := v.inv.Opts
		opts.Image = info
		if v.ov != nil {
			opts.AttachNetwork = v.ov.attacher
		}
		opts.OnMetadataReady = func(path string) { v.metadataSocket = path }
		if !hold {
			v.rep, v.runErr = h.opts.Run(ctx, opts)
			if v.timedOut.Load() && v.runErr != nil {
				v.runErr = fmt.Errorf("%w (timed out after %s)", v.runErr, v.inv.Timeout)
			}
			return
		}
		opts.Hold = func(hctx context.Context, g qemu.HeldGuest) error {
			timer.Stop()
			limit := time.AfterFunc(h.opts.HoldLimit, cancel)
			defer limit.Stop()
			v.held, v.holdCtx = g, hctx
			close(v.ready)
			select {
			case <-v.release:
				return v.releaseErr
			case <-hctx.Done():
				return hctx.Err()
			}
		}
		v.rep, v.runErr = h.opts.Run(ctx, opts)
		if v.timedOut.Load() && v.runErr != nil {
			v.runErr = fmt.Errorf("%w (timed out after %s before the guest was ready)", v.runErr, v.inv.Timeout)
		}
	}()
}

// releaseHold lets Hold return with err. It is idempotent.
func (v *vmValue) releaseHold(err error) {
	select {
	case <-v.release:
	default:
		v.releaseErr = err
		close(v.release)
	}
}

// describe summarizes a finished run for error messages.
func (v *vmValue) describe() string {
	var parts []string
	if v.rep != nil {
		parts = append(parts, "report status "+string(v.rep.Status))
		for _, c := range v.rep.Checks {
			if c.Required && c.Status != report.Passed {
				parts = append(parts, fmt.Sprintf("check %s %s: %s", c.Name, c.Status, c.Detail))
			}
		}
	} else {
		parts = append(parts, "no report")
	}
	if v.runErr != nil {
		parts = append(parts, "error: "+v.runErr.Error())
	}
	return strings.Join(parts, "; ")
}

// verdict is nil if the finished run passed.
func (v *vmValue) verdict() error {
	if v.runErr == nil && v.rep != nil && v.rep.Status == report.Passed {
		return nil
	}
	return fmt.Errorf("vm %q did not pass: %s", v.name, v.describe())
}

// --- start and stop ---------------------------------------------------------

func vmValues(builtinName string, args starlark.Tuple, kwargs []starlark.Tuple) ([]*vmValue, error) {
	if len(kwargs) > 0 {
		return nil, fmt.Errorf("%s: unexpected keyword arguments", builtinName)
	}
	if len(args) == 0 {
		return nil, fmt.Errorf("%s: at least one vm is required", builtinName)
	}
	vms := make([]*vmValue, len(args))
	seen := map[*vmValue]bool{}
	for i, a := range args {
		v, ok := a.(*vmValue)
		if !ok {
			return nil, fmt.Errorf("%s: argument %d is a %s, not a vm", builtinName, i+1, a.Type())
		}
		if seen[v] {
			return nil, fmt.Errorf("%s: vm %q is listed twice", builtinName, v.name)
		}
		seen[v] = true
		vms[i] = v
	}
	return vms, nil
}

// bStart implements start(*vms): boot all concurrently and return once every
// guest is verified and held.
func (h *Harness) bStart(args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	vms, err := vmValues("start", args, kwargs)
	if err != nil {
		return nil, err
	}
	for _, v := range vms {
		if v.started {
			return nil, fmt.Errorf("start: vm %q was already started", v.name)
		}
		cfg := v.inv.Opts.Config
		if !cfg.VerificationEnabled() {
			return nil, fmt.Errorf("start: vm %q: start() holds each guest after provisioning verification, so the options must enable it (pass --verify-provisioning with --ssh-user, or use a profile or config file that does); use run() for a run without a held session", v.name)
		}
		if cfg.VerifyReprovisioning {
			return nil, fmt.Errorf("start: vm %q: --verify-reprovisioning cannot be combined with a held session; use run()", v.name)
		}
	}
	for _, v := range vms {
		v.started = true
		h.logf("• starting vm %s", v.name)
		v.launch(true)
	}
	type outcome struct {
		v     *vmValue
		ready bool
	}
	events := make(chan outcome, len(vms))
	for _, v := range vms {
		go func() {
			select {
			case <-v.ready:
				events <- outcome{v, true}
			case <-v.done:
				select {
				case <-v.ready:
					events <- outcome{v, true}
				default:
					events <- outcome{v, false}
				}
			}
		}()
	}
	var failed []*vmValue
	readyVMs := map[*vmValue]bool{}
	aborted := false
	for range vms {
		o := <-events
		if o.ready {
			readyVMs[o.v] = true
			h.logf("• vm %s is ready (%s)", o.v.name, o.v.held.Network().GuestIP)
			continue
		}
		if aborted {
			// Collateral of the abort below, not a failure of its own.
			continue
		}
		aborted = true
		failed = append(failed, o.v)
		// Release the guests that are ready and cancel those still booting,
		// so a doomed start does not wait for them.
		for _, other := range vms {
			other.releaseHold(errors.New("another vm failed to start"))
			select {
			case <-other.ready:
			default:
				other.cancel()
			}
		}
	}
	if len(failed) == 0 {
		for _, v := range vms {
			v.state = vmRunning
		}
		return starlark.None, nil
	}
	// Cancel peers still booting and wait for every run to finish.
	for _, v := range vms {
		v.state = vmStopped
		<-v.done
	}
	var msg strings.Builder
	for _, v := range vms {
		switch {
		case v == failed[0]:
			fmt.Fprintf(&msg, "vm %q failed before it was ready: %s\n", v.name, v.describe())
		case readyVMs[v]:
			fmt.Fprintf(&msg, "vm %q was ready and was stopped because another vm failed to start\n", v.name)
		default:
			fmt.Fprintf(&msg, "vm %q was cancelled while booting because another vm failed to start (%s)\n", v.name, v.describe())
		}
	}
	return nil, fmt.Errorf("start: %s%s", msg.String(), h.tails())
}

// bStop implements stop(*vms): release the holds, wait for the runs and
// require every report to be passed.
func (h *Harness) bStop(args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	vms, err := vmValues("stop", args, kwargs)
	if err != nil {
		return nil, err
	}
	for _, v := range vms {
		if !v.started {
			return nil, fmt.Errorf("stop: vm %q was never started", v.name)
		}
	}
	for _, v := range vms {
		if v.state == vmRunning {
			v.releaseHold(nil)
		}
	}
	var errs []error
	for _, v := range vms {
		if v.state == vmRunning {
			<-v.done
			v.state = vmStopped
			h.logf("• vm %s stopped: report status %s", v.name, statusOf(v.rep))
		}
		if err := v.verdict(); err != nil {
			errs = append(errs, err)
		}
	}
	if len(errs) > 0 {
		return nil, fmt.Errorf("stop: %w", errors.Join(errs...))
	}
	return starlark.None, nil
}

// bRun implements run(*vms): boot all concurrently without holding them and
// wait for every run to finish. It does not judge the outcome: the scenario
// asserts on report() and error(), so expected failures can be tested.
func (h *Harness) bRun(args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	vms, err := vmValues("run", args, kwargs)
	if err != nil {
		return nil, err
	}
	for _, v := range vms {
		if v.started {
			return nil, fmt.Errorf("run: vm %q was already started", v.name)
		}
	}
	for _, v := range vms {
		v.started = true
		h.logf("• running vm %s", v.name)
		v.launch(false)
	}
	for _, v := range vms {
		<-v.done
		v.state = vmStopped
		h.logf("• vm %s finished: report status %s", v.name, statusOf(v.rep))
	}
	if err := h.ctx.Err(); err != nil {
		return nil, fmt.Errorf("run: %w", err)
	}
	return starlark.None, nil
}

func statusOf(r *report.Report) string {
	if r == nil {
		return "none"
	}
	return string(r.Status)
}
