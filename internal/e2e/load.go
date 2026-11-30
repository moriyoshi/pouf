// SPDX-License-Identifier: MIT OR Apache-2.0

package e2e

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"go.starlark.net/starlark"
	"go.starlark.net/syntax"
)

// resolveLoad maps the module string of load("lib/x.star", ...) to a path:
// relative to the directory of the loading file, so scenarios share helpers
// such as e2e/scenarios/lib/guest.star.
func resolveLoad(from, module string) (string, error) {
	if module == "" || filepath.IsAbs(module) || strings.Contains(module, `\`) {
		return "", fmt.Errorf("load(%q): the module must be a relative path with forward slashes", module)
	}
	if !strings.HasSuffix(module, ".star") {
		return "", fmt.Errorf("load(%q): the module must be a .star file", module)
	}
	return filepath.Join(filepath.Dir(from), filepath.FromSlash(module)), nil
}

// loadEntry is a loaded module; nil while it is being loaded (a cycle).
type loadEntry struct {
	globals starlark.StringDict
	err     error
}

// load implements the load statement of scenarios. A module runs once per
// scenario with the same builtins as the scenario; its globals are frozen.
func (h *Harness) load(thread *starlark.Thread, module string) (starlark.StringDict, error) {
	path, err := resolveLoad(thread.Name, module)
	if err != nil {
		return nil, err
	}
	if h.loaded == nil {
		h.loaded = map[string]*loadEntry{}
	}
	if e, ok := h.loaded[path]; ok {
		if e == nil {
			return nil, fmt.Errorf("load(%q): cycle in load graph", module)
		}
		return e.globals, e.err
	}
	h.loaded[path] = nil
	child := &starlark.Thread{Name: path, Load: h.load, Print: thread.Print}
	globals, err := starlark.ExecFileOptions(scenarioFileOptions, child, path, nil, h.predeclared())
	if err == nil {
		globals.Freeze()
	}
	h.loaded[path] = &loadEntry{globals, err}
	return globals, err
}

// loadStmts returns the load statements of a parsed file with their
// resolved paths.
func loadStmts(path string, f *syntax.File) ([]*syntax.LoadStmt, []string, error) {
	var stmts []*syntax.LoadStmt
	var paths []string
	for _, stmt := range f.Stmts {
		ls, ok := stmt.(*syntax.LoadStmt)
		if !ok {
			continue
		}
		p, err := resolveLoad(path, ls.ModuleName())
		if err != nil {
			return nil, nil, fmt.Errorf("%s: %w", ls.Load.String(), err)
		}
		stmts = append(stmts, ls)
		paths = append(paths, p)
	}
	return stmts, paths, nil
}

// topLevelNames are the globals a module defines: def statements and
// assignments at the top level, and its own loads.
func topLevelNames(f *syntax.File) map[string]bool {
	names := map[string]bool{}
	var bind func(e syntax.Expr)
	bind = func(e syntax.Expr) {
		switch e := e.(type) {
		case *syntax.Ident:
			names[e.Name] = true
		case *syntax.TupleExpr:
			for _, x := range e.List {
				bind(x)
			}
		case *syntax.ListExpr:
			for _, x := range e.List {
				bind(x)
			}
		case *syntax.ParenExpr:
			bind(e.X)
		}
	}
	for _, stmt := range f.Stmts {
		switch st := stmt.(type) {
		case *syntax.DefStmt:
			names[st.Name.Name] = true
		case *syntax.AssignStmt:
			bind(st.LHS)
		case *syntax.LoadStmt:
			for _, id := range st.To {
				names[id.Name] = true
			}
		}
	}
	return names
}

// checkFile is Check for one file and, recursively, the modules it loads:
// each must exist, resolve, and define the names loaded from it.
func checkFile(path string, seen map[string]bool) error {
	src, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if err := CheckSource(path, src); err != nil {
		return err
	}
	f, err := scenarioFileOptions.Parse(path, src, 0)
	if err != nil {
		return err
	}
	stmts, paths, err := loadStmts(path, f)
	if err != nil {
		return err
	}
	for i, ls := range stmts {
		p := paths[i]
		if !seen[p] {
			seen[p] = true
			if err := checkFile(p, seen); err != nil {
				return fmt.Errorf("%s: load(%q): %w", ls.Load.String(), ls.ModuleName(), err)
			}
		}
		msrc, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		mf, err := scenarioFileOptions.Parse(p, msrc, 0)
		if err != nil {
			return err
		}
		defined := topLevelNames(mf)
		for _, id := range ls.From {
			if !defined[id.Name] {
				return fmt.Errorf("%s: load(%q): the module does not define %s", ls.Load.String(), ls.ModuleName(), id.Name)
			}
		}
	}
	return nil
}
