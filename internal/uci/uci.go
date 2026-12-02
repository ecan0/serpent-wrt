// SPDX-License-Identifier: GPL-2.0

// Package uci reads OpenWrt UCI configuration files. It reads files only. It
// does not call the uci command, so it works in tests and off the router.
package uci

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"strings"
)

// Section is one `config <type> ['<name>']` block.
type Section struct {
	Type    string
	Name    string // empty for an anonymous section
	Options map[string]string
	Lists   map[string][]string
}

// Option returns the option value, or def when the option is not set.
func (s Section) Option(key, def string) string {
	if v, ok := s.Options[key]; ok {
		return v
	}
	return def
}

// ReadFile parses the UCI file at path.
func ReadFile(path string) ([]Section, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	secs, err := Parse(f)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return secs, nil
}

// Parse reads UCI syntax from r.
func Parse(r io.Reader) ([]Section, error) {
	var secs []Section
	sc := bufio.NewScanner(r)
	for n := 1; sc.Scan(); n++ {
		words, err := split(sc.Text())
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", n, err)
		}
		if len(words) == 0 {
			continue
		}
		switch words[0] {
		case "package":
			continue
		case "config":
			if len(words) < 2 || len(words) > 3 {
				return nil, fmt.Errorf("line %d: config needs a type and an optional name", n)
			}
			s := Section{Type: words[1], Options: map[string]string{}, Lists: map[string][]string{}}
			if len(words) == 3 {
				s.Name = words[2]
			}
			secs = append(secs, s)
		case "option", "list":
			if len(secs) == 0 {
				return nil, fmt.Errorf("line %d: %s before any config section", n, words[0])
			}
			if len(words) != 3 {
				return nil, fmt.Errorf("line %d: %s needs a name and a value", n, words[0])
			}
			s := &secs[len(secs)-1]
			if words[0] == "option" {
				s.Options[words[1]] = words[2]
			} else {
				s.Lists[words[1]] = append(s.Lists[words[1]], words[2])
			}
		default:
			return nil, fmt.Errorf("line %d: unknown keyword %q", n, words[0])
		}
	}
	return secs, sc.Err()
}

// split breaks a line into words. A word can join quoted and unquoted parts,
// as in 'it'\''s'. Single quotes keep everything literal. Double quotes allow
// backslash escapes. A '#' outside quotes starts a comment.
func split(line string) ([]string, error) {
	var (
		words []string
		cur   strings.Builder
		inTok bool
	)
	for i := 0; i < len(line); i++ {
		c := line[i]
		switch {
		case c == '#' && !inTok:
			return words, nil
		case c == ' ' || c == '\t':
			if inTok {
				words = append(words, cur.String())
				cur.Reset()
				inTok = false
			}
		case c == '\'':
			inTok = true
			end := strings.IndexByte(line[i+1:], '\'')
			if end < 0 {
				return nil, fmt.Errorf("unterminated single quote")
			}
			cur.WriteString(line[i+1 : i+1+end])
			i += end + 1
		case c == '"':
			inTok = true
			i++
			for ; i < len(line) && line[i] != '"'; i++ {
				if line[i] == '\\' && i+1 < len(line) {
					i++
				}
				cur.WriteByte(line[i])
			}
			if i >= len(line) {
				return nil, fmt.Errorf("unterminated double quote")
			}
		case c == '\\' && i+1 < len(line):
			inTok = true
			i++
			cur.WriteByte(line[i])
		default:
			inTok = true
			cur.WriteByte(c)
		}
	}
	if inTok {
		words = append(words, cur.String())
	}
	return words, nil
}
