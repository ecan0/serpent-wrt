// SPDX-License-Identifier: GPL-2.0

package feed

import (
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

func prefixes(t *testing.T, ss ...string) []netip.Prefix {
	t.Helper()
	out := make([]netip.Prefix, 0, len(ss))
	for _, s := range ss {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}

func TestParseFormats(t *testing.T) {
	tests := []struct {
		name string
		body string
		want []string
	}{
		{
			name: "plain addresses and prefixes",
			body: "\ufeff8.8.8.8\n1.2.3.4/24\n2a00:1450::1\n2a00:1450::/32\n",
			want: []string{"1.2.3.0/24", "8.8.8.8/32", "2a00:1450::/32", "2a00:1450::1/128"},
		},
		{
			name: "comments, blank lines and CRLF",
			body: "# header\r\n; other header\r\n\r\n   \r\n  9.9.9.9  \r\n9.9.9.10 # inline\r\n",
			want: []string{"9.9.9.9/32", "9.9.9.10/32"},
		},
		{
			name: "Spamhaus DROP text",
			body: "; Spamhaus DROP List 2026/12/02\n; https://www.spamhaus.org/drop/drop.txt\n1.10.16.0/20 ; SBL256894\n1.19.0.0/16;SBL434604\n; EOF\n",
			want: []string{"1.10.16.0/20", "1.19.0.0/16"},
		},
		{
			name: "Spamhaus DROP JSON",
			body: `{"cidr":"1.10.16.0/20","sblid":"SBL256894","rir":"apnic"}` + "\n" +
				`{"cidr":"2001:678:254::/48","sblid":"SBL697648","rir":"ripencc"}` + "\n" +
				`{"type":"metadata","timestamp":1796218004,"size":107237,"records":2,"copyright":"(c) 2026 The Spamhaus Project SLU"}` + "\n",
			want: []string{"1.10.16.0/20", "2001:678:254::/48"},
		},
		{
			name: "FireHOL netset",
			body: "#\n# firehol_level1\n#\n# ipv4 hash:net ipset\n#\n1.10.16.0/20\n1.19.0.0/16\n2.26.75.0/24\n",
			want: []string{"1.10.16.0/20", "1.19.0.0/16", "2.26.75.0/24"},
		},
		{
			name: "duplicates and host bits",
			body: "5.6.7.8/16\n5.6.0.0/16\n5.6.7.8\n5.6.7.8/32\n",
			want: []string{"5.6.0.0/16", "5.6.7.8/32"},
		},
		{
			name: "IPv4-mapped IPv6",
			body: "::ffff:8.8.4.4\n::ffff:9.9.0.0/112\n",
			want: []string{"8.8.4.4/32", "9.9.0.0/16"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res, err := Parse(strings.NewReader(tt.body), ParseOptions{})
			if err != nil {
				t.Fatalf("Parse: %v", err)
			}
			if res.RejectedTotal != 0 {
				t.Fatalf("rejected %v", res.Rejected)
			}
			want := prefixes(t, tt.want...)
			if !slices.Equal(res.Prefixes, want) {
				t.Fatalf("prefixes = %v, want %v", res.Prefixes, want)
			}
			if wantLines := strings.Count(tt.body, "\n"); res.Lines != wantLines {
				t.Fatalf("lines = %d, want %d", res.Lines, wantLines)
			}
		})
	}
}

func TestParseRejections(t *testing.T) {
	tests := []struct {
		line   string
		reason string
	}{
		{"not-an-ip", ReasonSyntax},
		{"1.2.3.0/33", ReasonSyntax},
		{"1.2.3", ReasonSyntax},
		{`{"cidr":`, ReasonJSON},
		{`{"sblid":"SBL1"}`, ReasonJSON + ": no cidr field"},
		{`{"cidr":"bogus"}`, ReasonSyntax},
		{"1.2.3.4 extra", ReasonTrailing},
		{"fe80::1%eth0", ReasonZone},
		{"fe80::%eth0/64", ReasonZone},
		{"0.0.0.0/0", ReasonDefault},
		{"::/0", ReasonDefault},
		{"1.0.0.0/7", ReasonTooShort},
		{"2001::/15", ReasonTooShort},
		{"10.1.2.3", ReasonNonGlobal + ": 10.0.0.0/8"},
		{"172.0.0.0/8", ReasonNonGlobal + ": 172.16.0.0/12"},
		{"192.168.1.0/24", ReasonNonGlobal},
		{"100.64.1.1", ReasonNonGlobal},
		{"127.0.0.1", ReasonNonGlobal},
		{"224.0.0.1", ReasonNonGlobal},
		{"255.255.255.255", ReasonNonGlobal},
		{"203.0.113.9", ReasonNonGlobal},
		{"::1", ReasonNonGlobal},
		{"fc00::1", ReasonNonGlobal},
		{"ff02::1", ReasonNonGlobal},
		{"2001:db8::1", ReasonNonGlobal + ": 2001:db8::/32"},
		{"::ffff:0:0/95", ReasonNonGlobal},
		{"::ffff:10.0.0.1", ReasonNonGlobal},
		{"8.8.8.8", ReasonAllowlist + ": 8.8.8.0/24"},
		{"8.0.0.0/8", ReasonAllowlist + ": 8.8.8.0/24"},
		{"2606:4700::1111", ReasonAllowlist + ": 2606:4700::/32"},
	}
	opt := ParseOptions{Allowlist: prefixes(t, "8.8.8.1/24", "2606:4700::/32")}
	var b strings.Builder
	b.WriteString("# header\n")
	for _, tt := range tests {
		b.WriteString(tt.line + "\n")
	}
	b.WriteString("8.8.9.0/24\n")

	res, err := Parse(strings.NewReader(b.String()), opt)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if want := prefixes(t, "8.8.9.0/24"); !slices.Equal(res.Prefixes, want) {
		t.Fatalf("prefixes = %v, want %v", res.Prefixes, want)
	}
	if res.RejectedTotal != len(tests) || len(res.Rejected) != len(tests) {
		t.Fatalf("rejected total %d, records %d, want %d", res.RejectedTotal, len(res.Rejected), len(tests))
	}
	for i, tt := range tests {
		r := res.Rejected[i]
		if r.Line != i+2 || r.Text != tt.line || !strings.HasPrefix(r.Reason, tt.reason) {
			t.Errorf("rejection %d = %+v, want line %d text %q reason %q", i, r, i+2, tt.line, tt.reason)
		}
	}
}

func TestParseAllowNonGlobal(t *testing.T) {
	res, err := Parse(strings.NewReader("10.0.0.1\nfd00::/64\n0.0.0.0/0\n"), ParseOptions{AllowNonGlobal: true})
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if want := prefixes(t, "10.0.0.1/32", "fd00::/64"); !slices.Equal(res.Prefixes, want) {
		t.Fatalf("prefixes = %v, want %v", res.Prefixes, want)
	}
	if res.RejectedTotal != 1 || res.Rejected[0].Reason != ReasonDefault {
		t.Fatalf("rejected = %+v, want one default route", res.Rejected)
	}
}

func TestParseMaxEntries(t *testing.T) {
	body := "1.1.1.1\n1.1.1.1\n2.2.2.2\n3.3.3.3\n"
	res, err := Parse(strings.NewReader(body), ParseOptions{MaxEntries: 3})
	if err != nil {
		t.Fatalf("at the limit: %v", err)
	}
	if len(res.Prefixes) != 3 {
		t.Fatalf("prefixes = %v", res.Prefixes)
	}

	res, err = Parse(strings.NewReader(body), ParseOptions{MaxEntries: 2})
	if !errors.Is(err, ErrTooManyEntries) {
		t.Fatalf("past the limit: err = %v, want ErrTooManyEntries", err)
	}
	if res.Prefixes != nil {
		t.Fatalf("past the limit: prefixes = %v, want none", res.Prefixes)
	}
}

func TestParseRejectionCap(t *testing.T) {
	body := strings.Repeat("junk\n", MaxRejections+5) + strings.Repeat("x", 500) + "\n"
	res, err := Parse(strings.NewReader(body), ParseOptions{})
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if res.RejectedTotal != MaxRejections+6 || len(res.Rejected) != MaxRejections {
		t.Fatalf("rejected total %d, records %d", res.RejectedTotal, len(res.Rejected))
	}

	res, err = Parse(strings.NewReader(strings.Repeat("y", 500)+"\n"), ParseOptions{})
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if got := len(res.Rejected[0].Text); got != maxRejectionText {
		t.Fatalf("rejection text length = %d, want %d", got, maxRejectionText)
	}
}

func TestParseLongLine(t *testing.T) {
	body := "1.1.1.1\n" + strings.Repeat("a", 70<<10) + "\n"
	if _, err := Parse(strings.NewReader(body), ParseOptions{}); err == nil {
		t.Fatal("Parse accepted a 70 KiB line")
	}
}
