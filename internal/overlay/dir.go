// SPDX-License-Identifier: MIT OR Apache-2.0

package overlay

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

// ControlSocketName is the control socket's file name in a network's directory.
const ControlSocketName = "control.sock"

// DefaultBase returns the directory that holds one subdirectory per network,
// and the already-trusted ancestor below which every directory is created and
// checked: $XDG_RUNTIME_DIR/pouf/networks, or /tmp/pouf-UID/networks.
func DefaultBase() (base, trusted string) {
	if x := os.Getenv("XDG_RUNTIME_DIR"); x != "" {
		return filepath.Join(x, "pouf", "networks"), x
	}
	return filepath.Join(os.TempDir(), "pouf-"+strconv.Itoa(os.Getuid()), "networks"), os.TempDir()
}

// NetworkDir returns the directory of the network name under base.
func NetworkDir(base, name string) string { return filepath.Join(base, name) }

// EnsureDir creates path with mode 0700 and checks every directory from just
// below trusted down to path: each must be a real directory owned by the
// current user with mode exactly 0700. An empty trusted checks only path (missing parents are still created).
func EnsureDir(path, trusted string) error {
	path = filepath.Clean(path)
	var chain []string
	if rel, err := filepath.Rel(trusted, path); trusted != "" && err == nil && !strings.HasPrefix(rel, "..") && rel != "." {
		for p := path; p != filepath.Clean(trusted); p = filepath.Dir(p) {
			chain = append([]string{p}, chain...)
		}
	} else {
		// No trusted ancestor: create missing parents, check only path.
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return err
		}
		chain = []string{path}
	}
	for _, p := range chain {
		if err := os.Mkdir(p, 0o700); err != nil && !os.IsExist(err) {
			return fmt.Errorf("create %s: %w", p, err)
		}
		if err := checkDir(p); err != nil {
			return err
		}
	}
	return nil
}

func checkDir(p string) error {
	fi, err := os.Lstat(p)
	if err != nil {
		return err
	}
	if !fi.IsDir() {
		return fmt.Errorf("%s is not a directory", p)
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && int(st.Uid) != os.Getuid() {
		return fmt.Errorf("%s is owned by uid %d, not %d", p, st.Uid, os.Getuid())
	}
	if m := fi.Mode().Perm(); m != 0o700 {
		return fmt.Errorf("%s has mode %04o, want 0700", p, m)
	}
	return nil
}
