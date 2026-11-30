// SPDX-License-Identifier: MIT OR Apache-2.0

package report

import "testing"

func TestRequiredChecksDetermineStatus(t *testing.T) {
	cases := []struct {
		checks []Check
		want   Status
	}{
		{[]Check{{Status: Passed, Required: true}, {Status: Unsupported}}, Passed},
		{[]Check{{Status: Passed, Required: true}, {Status: Unsupported, Required: true}}, Inconclusive},
		{[]Check{{Status: Inconclusive, Required: true}, {Status: Failed, Required: true}}, Failed},
	}
	for _, tc := range cases {
		r := Report{Checks: tc.checks}
		r.Complete()
		if r.Status != tc.want {
			t.Errorf("got %s, want %s", r.Status, tc.want)
		}
	}
}

// Run can return an error after every check added so far passed, for example
// when a supervision branch returns the context error without its own check.
func TestErrorPreventsPassedStatus(t *testing.T) {
	r := Report{Checks: []Check{{Status: Passed, Required: true}}, Error: "context canceled"}
	r.Complete()
	if r.Status != Inconclusive {
		t.Fatalf("report with an error has status %s", r.Status)
	}
	r = Report{Checks: []Check{{Status: Failed, Required: true}}, Error: "serial assertion not observed"}
	r.Complete()
	if r.Status != Failed {
		t.Fatalf("failed report with an error has status %s", r.Status)
	}
}
