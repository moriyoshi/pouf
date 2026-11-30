// SPDX-License-Identifier: MIT OR Apache-2.0

package gce

import (
	"strings"
	"testing"
)

func value(s string) *string { return &s }
func TestStartupScriptSelectsInstanceThenProjectAndRejectsUnsupportedData(t *testing.T) {
	for _, tc := range []struct {
		config Config
		want   string
		bad    bool
	}{
		{config: Config{}, bad: true},
		{config: Config{Initial: Update{InstanceAttributes: map[string]*string{"startup-script": value("instance")}, ProjectAttributes: map[string]*string{"startup-script": value("project")}}}, want: "instance"},
		{config: Config{Initial: Update{InstanceAttributes: map[string]*string{"startup-script": value("")}, ProjectAttributes: map[string]*string{"startup-script": value("project")}}}, want: "project"},
		{config: Config{Initial: Update{InstanceAttributes: map[string]*string{"startup-script-url": value("https://example.invalid/script"), "startup-script": value("inline")}}}, bad: true},
		{config: Config{Initial: Update{InstanceAttributes: map[string]*string{"startup-script": value(strings.Repeat("x", MaxStartupScriptBytes+1))}}}, bad: true},
		{config: Config{Initial: Update{InstanceAttributes: map[string]*string{"startup-script": value(string([]byte{255}))}}}, bad: true},
	} {
		got, err := StartupScript(tc.config)
		if (err != nil) != tc.bad || !tc.bad && got != tc.want {
			t.Fatalf("selection=%q error=%v expected=%q bad=%v", got, err, tc.want, tc.bad)
		}
	}
}

func TestStartupVerificationFreezesScriptsWithoutBlockingOtherUpdates(t *testing.T) {
	service, err := New(Config{FreezeStartupScript: true, Initial: Update{InstanceAttributes: map[string]*string{"startup-script": value("#!/bin/sh\nexit 0")}}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, patch := range []Update{
		{InstanceAttributes: map[string]*string{"startup-script": value("replacement")}},
		{ProjectAttributes: map[string]*string{"startup-script": nil}},
		{InstanceAttributes: map[string]*string{"startup-script-url": value("http://invalid")}},
	} {
		if _, err := service.Apply(patch); err == nil {
			t.Fatal("verified script changed after its digest was recorded")
		}
	}
	if changed, err := service.Apply(Update{ProjectAttributes: map[string]*string{"environment": value("updated")}}); err != nil || !changed {
		t.Fatal("unrelated metadata updates blocked")
	}
}
