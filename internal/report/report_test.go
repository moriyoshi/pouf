// SPDX-License-Identifier: MIT OR Apache-2.0

package report

import (
	"encoding/json"
	"strings"
	"testing"
)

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

func TestReproducibilityFieldsAreOmittedWhenUnset(t *testing.T) {
	data, err := json.Marshal(Report{Invocation: &Invocation{}})
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"identity_source", "clock", "seed", "seed_source", "reproduce"} {
		if strings.Contains(string(data), `"`+key+`"`) {
			t.Fatalf("%s present when unset: %s", key, data)
		}
	}
	data, err = json.Marshal(Report{InstanceID: "i-0123abcd", IdentitySource: "seed", Clock: "2026-11-30T00:00:00Z", Invocation: &Invocation{Seed: "s", SeedSource: "random", Reproduce: "note"}})
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{`"identity_source":"seed"`, `"clock":"2026-11-30T00:00:00Z"`, `"seed":"s"`, `"seed_source":"random"`, `"reproduce":"note"`} {
		if !strings.Contains(string(data), field) {
			t.Fatalf("%s missing: %s", field, data)
		}
	}
}
