// SPDX-License-Identifier: MIT OR Apache-2.0

package verify

import (
	"testing"

	"pouf/internal/provider/gce"
	"pouf/internal/report"
)

func TestGCEEvidenceRequiresCorrectDatasourceProductAndInstance(t *testing.T) {
	identity, _ := gce.NewIdentity("1234567890123456789")
	base := Evidence{Complete: true, CurrentBoot: true, Datasource: "DataSourceGCELocal", InstanceID: identity.InstanceID, UUID: identity.UUID, Manufacturer: identity.Manufacturer, Product: identity.Product}
	cases := []struct {
		name, check string
		change      func(*Evidence)
		want        report.Status
	}{
		{"valid", "datasource-selected", func(*Evidence) {}, report.Passed},
		{"network-datasource", "datasource-selected", func(e *Evidence) { e.Datasource = "DataSourceGCE [seed=metadata.google.internal]" }, report.Passed},
		{"ec2-datasource", "datasource-selected", func(e *Evidence) { e.Datasource = "DataSourceEc2Local" }, report.Failed},
		{"deceptive-datasource", "datasource-selected", func(e *Evidence) { e.Datasource = "DataSourceGCEFake" }, report.Failed},
		{"old-instance", "instance-identity", func(e *Evidence) { e.InstanceID = "1234567890123456788" }, report.Failed},
		{"wrong-product", "machine-identity", func(e *Evidence) { e.Product = "QEMU" }, report.Failed},
		{"missing-product", "machine-identity", func(e *Evidence) { e.Product = "" }, report.Inconclusive},
		{"wrong-manufacturer", "machine-identity", func(e *Evidence) { e.Manufacturer = "Amazon EC2" }, report.Failed},
		{"wrong-uuid", "machine-identity", func(e *Evidence) { e.UUID = "other" }, report.Failed},
		{"cloud-init-errors", "cloud-init", func(e *Evidence) { e.Errors = []string{"failed"} }, report.Failed},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := base
			tc.change(&e)
			for _, check := range Evaluate(e, identity.InstanceID, identity) {
				if check.Name == tc.check {
					if check.Status != tc.want {
						t.Fatalf("%+v", check)
					}
					return
				}
			}
			t.Fatal("check missing")
		})
	}
}
