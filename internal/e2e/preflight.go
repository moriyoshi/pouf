package e2e

import (
	"fmt"
	"os"
	"os/exec"
	"sort"
	"strings"

	"go.starlark.net/syntax"

	"pouf/internal/qemu"
)

// Capability is a kind of environmental requirement. Preflight probes each
// distinct requirement once and reports a legible result up front, so a
// missing tool fails fast with a diagnostic instead of deep inside a run.
type Capability int

// The capabilities.
const (
	// CapQEMU is a QEMU system emulator executable. The subject is its
	// command or path.
	CapQEMU Capability = iota
	// CapQEMUImg is the qemu-img tool, used to make disposable overlays.
	CapQEMUImg
	// CapFirmware is a UEFI firmware file named by the scenario; required
	// only when an arm64 guest is planned.
	CapFirmware
	// CapKVM is read-write access to /dev/kvm, required when a scenario
	// selects --accel kvm.
	CapKVM
	// CapInternet is the explicit opt-in to reach real networks, required by
	// scenarios that use public egress.
	CapInternet
)

var capNames = map[Capability]string{CapQEMU: "qemu", CapQEMUImg: "qemu-img", CapFirmware: "firmware", CapKVM: "kvm", CapInternet: "internet"}

// Name is the short stable identifier of the capability.
func (c Capability) Name() string { return capNames[c] }

// Hint says how to satisfy a missing capability.
func (c Capability) Hint() string {
	switch c {
	case CapQEMU:
		return "install QEMU, or set POUF_QEMU / pass --qemu-binary to an emulator for the guest architecture"
	case CapQEMUImg:
		return "install qemu-utils (qemu-img)"
	case CapFirmware:
		return "install the AAVMF package (qemu-efi-aarch64) for arm64 UEFI guests"
	case CapKVM:
		return "run on a host with KVM and read-write access to /dev/kvm, or use --accel tcg"
	case CapInternet:
		return "pass --allow-internet to pouf-e2e; scenarios with egress public contact real networks and are not hermetic"
	}
	return ""
}

// Requirement is one capability with its subject (a binary name, a path).
type Requirement struct {
	Cap     Capability
	Subject string
}

func (r Requirement) String() string {
	if r.Subject == "" {
		return r.Cap.Name()
	}
	return r.Cap.Name() + " " + r.Subject
}

// CheckResult is the outcome of probing one requirement.
type CheckResult struct {
	Req        Requirement
	OK         bool
	Detail     string
	RequiredBy []string // scenario paths that need it, in command-line order
}

// Probes are the environment queries of Preflight; tests substitute fakes.
type Probes struct {
	LookPath func(name string) (string, error)
	Stat     func(path string) error
	OpenKVM  func() error
	Getenv   func(string) (string, bool)
	// HostArch is the default guest architecture ("amd64" or "arm64").
	HostArch      string
	AllowInternet bool
}

// DefaultProbes probe the real host.
func DefaultProbes(hostArch string, allowInternet bool) Probes {
	return Probes{
		LookPath: exec.LookPath,
		Stat:     func(p string) error { _, err := os.Stat(p); return err },
		OpenKVM: func() error {
			f, err := os.OpenFile("/dev/kvm", os.O_RDWR, 0)
			if err != nil {
				return err
			}
			return f.Close()
		},
		Getenv:        os.LookupEnv,
		HostArch:      hostArch,
		AllowInternet: allowInternet,
	}
}

// scan is what a token scan of one scenario finds.
type scan struct {
	usesVM      bool
	archs       []string // literal --arch values, or from POUF_BOOT_ARCH
	archFromEnv bool
	binaries    []string // literal --qemu-binary values
	qemuEnv     bool     // the scenario reads POUF_QEMU
	kvm         bool
	internet    bool
	firmware    []string // string literals naming *.fd files
}

// scanScenario finds the capabilities a scenario needs. It is a static scan
// of string literals and calls, not an execution: values computed at run time
// are invisible to it. Documented conventions make the common ones visible:
// literal --arch/--accel/--qemu-binary/--egress options, the environment
// variables POUF_BOOT_ARCH and POUF_QEMU, literal *.fd firmware paths and
// overlay(..., egress="public").
func scanScenario(path string, src []byte) (*scan, error) {
	f, err := scenarioFileOptions.Parse(path, src, 0)
	if err != nil {
		return nil, err
	}
	s := &scan{}
	// flag handles one command-line option and its value, when the value is a
	// literal; a computed value (value == "") is invisible to the scan.
	flag := func(name, value string) {
		switch name {
		case "--arch":
			if value == "amd64" || value == "arm64" {
				s.archs = append(s.archs, value)
			}
		case "--accel":
			if value == "kvm" {
				s.kvm = true
			}
		case "--qemu-binary":
			if value != "" {
				s.binaries = append(s.binaries, value)
			}
		case "--egress":
			if value == "public" {
				s.internet = true
			}
		}
	}
	syntax.Walk(f, func(n syntax.Node) bool {
		switch n := n.(type) {
		case *syntax.Literal:
			str, ok := n.Value.(string)
			if !ok || n.Token != syntax.STRING {
				break
			}
			switch {
			case str == "POUF_BOOT_ARCH":
				s.archFromEnv = true
			case str == "POUF_QEMU":
				s.qemuEnv = true
			case strings.HasPrefix(str, "/") && strings.HasSuffix(str, ".fd"):
				s.firmware = append(s.firmware, str)
			case strings.HasPrefix(str, "--"):
				if name, value, ok := strings.Cut(str, "="); ok {
					flag(name, value)
				}
			}
		case *syntax.ListExpr:
			s.scanElems(n.List, flag)
		case *syntax.TupleExpr:
			s.scanElems(n.List, flag)
		case *syntax.CallExpr:
			id, ok := n.Fn.(*syntax.Ident)
			if !ok {
				break
			}
			switch id.Name {
			case "vm":
				s.usesVM = true
			case "overlay":
				for i, a := range n.Args {
					// egress is the third positional parameter or a keyword.
					if i == 2 && isLiteral(a, "public") {
						s.internet = true
					}
					if b, ok := a.(*syntax.BinaryExpr); ok && b.Op == syntax.EQ {
						if x, ok := b.X.(*syntax.Ident); ok && x.Name == "egress" && isLiteral(b.Y, "public") {
							s.internet = true
						}
					}
				}
			}
		}
		return true
	})
	return s, nil
}

// scanElems pairs each literal "--option" element with the literal element
// that follows it.
func (s *scan) scanElems(elems []syntax.Expr, flag func(name, value string)) {
	for i, e := range elems {
		l, ok := e.(*syntax.Literal)
		if !ok || l.Token != syntax.STRING {
			continue
		}
		name, _ := l.Value.(string)
		if !strings.HasPrefix(name, "--") || strings.Contains(name, "=") {
			continue
		}
		value := ""
		if i+1 < len(elems) {
			if v, ok := elems[i+1].(*syntax.Literal); ok && v.Token == syntax.STRING {
				value, _ = v.Value.(string)
			}
		}
		flag(name, value)
	}
}

func isLiteral(e syntax.Expr, want string) bool {
	l, ok := e.(*syntax.Literal)
	if !ok {
		return false
	}
	s, _ := l.Value.(string)
	return l.Token == syntax.STRING && s == want
}

// needs turns a scan into requirements under the probes' environment.
func (s *scan) needs(p Probes) []Requirement {
	var out []Requirement
	if s.internet {
		out = append(out, Requirement{CapInternet, ""})
	}
	if !s.usesVM {
		return out
	}
	archs := append([]string(nil), s.archs...)
	if s.archFromEnv {
		if v, ok := p.Getenv("POUF_BOOT_ARCH"); ok && v != "" {
			archs = append(archs, v)
		}
	}
	if len(archs) == 0 {
		archs = append(archs, p.HostArch)
	}
	binaries := append([]string(nil), s.binaries...)
	if s.qemuEnv {
		if v, ok := p.Getenv("POUF_QEMU"); ok && v != "" {
			binaries = append(binaries, v)
		}
	}
	if len(binaries) == 0 {
		for _, a := range archs {
			binaries = append(binaries, qemu.Config{Arch: a}.Binary())
		}
	}
	for _, b := range binaries {
		out = append(out, Requirement{CapQEMU, b})
	}
	out = append(out, Requirement{CapQEMUImg, "qemu-img"})
	for _, a := range archs {
		if a == "arm64" {
			for _, fw := range s.firmware {
				out = append(out, Requirement{CapFirmware, fw})
			}
			break
		}
	}
	if s.kvm {
		out = append(out, Requirement{CapKVM, "/dev/kvm"})
	}
	return out
}

// Preflight scans the scenarios and probes each distinct requirement once.
// Results are ordered by capability and subject; RequiredBy attributes each
// to the scenarios that need it.
func Preflight(paths []string, p Probes) ([]CheckResult, error) {
	by := map[Requirement][]string{}
	for _, path := range paths {
		src, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		sc, err := scanScenario(path, src)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		seen := map[Requirement]bool{}
		for _, r := range sc.needs(p) {
			if !seen[r] {
				seen[r] = true
				by[r] = append(by[r], path)
			}
		}
	}
	reqs := make([]Requirement, 0, len(by))
	for r := range by {
		reqs = append(reqs, r)
	}
	sort.Slice(reqs, func(i, j int) bool {
		if reqs[i].Cap != reqs[j].Cap {
			return reqs[i].Cap < reqs[j].Cap
		}
		return reqs[i].Subject < reqs[j].Subject
	})
	results := make([]CheckResult, len(reqs))
	for i, r := range reqs {
		ok, detail := probe(r, p)
		results[i] = CheckResult{Req: r, OK: ok, Detail: detail, RequiredBy: by[r]}
	}
	return results, nil
}

func probe(r Requirement, p Probes) (bool, string) {
	switch r.Cap {
	case CapQEMU, CapQEMUImg:
		path, err := p.LookPath(r.Subject)
		if err != nil {
			return false, r.Subject + " not found"
		}
		return true, path
	case CapFirmware:
		if err := p.Stat(r.Subject); err != nil {
			return false, r.Subject + " is not readable: " + err.Error()
		}
		return true, r.Subject
	case CapKVM:
		if err := p.OpenKVM(); err != nil {
			return false, "/dev/kvm: " + err.Error()
		}
		return true, "/dev/kvm is accessible"
	case CapInternet:
		if !p.AllowInternet {
			return false, "scenarios with public egress contact real networks and are not hermetic; --allow-internet was not given"
		}
		return true, "--allow-internet given"
	}
	return false, "unknown capability"
}

// FirstFailure returns the first failed result, or nil.
func FirstFailure(results []CheckResult) *CheckResult {
	for i := range results {
		if !results[i].OK {
			return &results[i]
		}
	}
	return nil
}

// FormatPreflight renders the results, one line per requirement, with the
// scenarios that need it and a hint for each failure.
func FormatPreflight(results []CheckResult) string {
	var b strings.Builder
	for _, r := range results {
		mark := "ok  "
		if !r.OK {
			mark = "FAIL"
		}
		fmt.Fprintf(&b, "  [%s] %s: %s\n", mark, r.Req, r.Detail)
		fmt.Fprintf(&b, "         required by: %s\n", strings.Join(r.RequiredBy, ", "))
		if !r.OK {
			fmt.Fprintf(&b, "         hint: %s\n", r.Req.Cap.Hint())
		}
	}
	return b.String()
}
