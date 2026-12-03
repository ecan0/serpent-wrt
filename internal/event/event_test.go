// SPDX-License-Identifier: GPL-2.0

package event

import (
	"encoding/json"
	"net/netip"
	"testing"
	"time"
)

func TestJSONShape(t *testing.T) {
	e := Event{
		Timestamp:   time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC),
		Event:       Meta{Kind: KindAlert, Category: []string{"network", "intrusion_detection"}, Action: ActionExtScan, Severity: 3},
		Rule:        &Rule{Name: ActionExtScan},
		Network:     &Network{Direction: "inbound", Transport: "tcp"},
		Source:      &Endpoint{IP: netip.MustParseAddr("198.51.100.7")},
		Destination: &Endpoint{Address: "lan-3f9a1c2b", Port: 22},
		Observer:    NewObserver("0.2.0", "router"),
	}
	b, err := json.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"@timestamp":"2026-12-20T10:00:00Z","event":{"kind":"alert","category":["network","intrusion_detection"],"action":"ext_scan","severity":3},` +
		`"rule":{"name":"ext_scan"},"network":{"direction":"inbound","transport":"tcp"},"source":{"ip":"198.51.100.7"},` +
		`"destination":{"port":22,"address":"lan-3f9a1c2b"},"observer":{"type":"ids","product":"serpent","version":"0.2.0","hostname":"router"}}`
	if string(b) != want {
		t.Fatalf("got\n%s\nwant\n%s", b, want)
	}
}
