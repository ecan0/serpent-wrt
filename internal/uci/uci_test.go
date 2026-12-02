// SPDX-License-Identifier: GPL-2.0

package uci

import (
	"reflect"
	"strings"
	"testing"
)

func TestParse(t *testing.T) {
	in := `
# comment
package firewall

config defaults
	option input 'REJECT'

config zone 'wan_zone'
	option name wan
	list network 'wan'
	list network "wan6"   # trailing comment
	option note 'it'\''s "quoted"'
	option path "a\"b"
`
	secs, err := Parse(strings.NewReader(in))
	if err != nil {
		t.Fatal(err)
	}
	if len(secs) != 2 {
		t.Fatalf("got %d sections", len(secs))
	}
	if secs[0].Type != "defaults" || secs[0].Name != "" || secs[0].Option("input", "") != "REJECT" {
		t.Fatalf("defaults: %+v", secs[0])
	}
	z := secs[1]
	if z.Type != "zone" || z.Name != "wan_zone" || z.Option("name", "") != "wan" {
		t.Fatalf("zone: %+v", z)
	}
	if !reflect.DeepEqual(z.Lists["network"], []string{"wan", "wan6"}) {
		t.Fatalf("networks %q", z.Lists["network"])
	}
	if got := z.Option("note", ""); got != `it's "quoted"` {
		t.Fatalf("note %q", got)
	}
	if got := z.Option("path", ""); got != `a"b` {
		t.Fatalf("path %q", got)
	}
	if got := z.Option("missing", "def"); got != "def" {
		t.Fatalf("default %q", got)
	}
}

func TestParseErrors(t *testing.T) {
	for _, in := range []string{
		"option a 'b'",             // option before config
		"config",                   // no type
		"config zone\noption a",    // no value
		"config zone\nfoo a 'b'",   // unknown keyword
		"config zone\noption a 'b", // unterminated quote
	} {
		if _, err := Parse(strings.NewReader(in)); err == nil {
			t.Errorf("no error for %q", in)
		}
	}
}
