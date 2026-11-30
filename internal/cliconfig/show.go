// SPDX-License-Identifier: MIT OR Apache-2.0

package cliconfig

import (
	"fmt"
	"io"
	"text/tabwriter"
)

// WriteText prints the files read, the profile chain and every option with
// its effective value and source.
func (r *Resolution) WriteText(w io.Writer) error {
	fmt.Fprintf(w, "command: %s\n", r.Command)
	if len(r.Files) == 0 {
		fmt.Fprintln(w, "files: (none)")
	} else {
		fmt.Fprintln(w, "files:")
		for _, f := range r.Files {
			fmt.Fprintf(w, "  %s  sha256:%s\n", f.Path, f.SHA256)
		}
	}
	if len(r.Chain) == 0 {
		fmt.Fprintln(w, "profile chain: (none)")
	} else {
		fmt.Fprint(w, "profile chain: ")
		for i, n := range r.Chain {
			if i > 0 {
				fmt.Fprint(w, " -> ")
			}
			fmt.Fprint(w, n)
		}
		fmt.Fprintln(w)
	}
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "OPTION\tVALUE\tSOURCE")
	for _, o := range r.Options {
		fmt.Fprintf(tw, "%s\t%s\t%s\n", o.Name, Describe(o.Value), o.Source)
	}
	return tw.Flush()
}
