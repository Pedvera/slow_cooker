// Package rules decides whether a request belongs in the trap.
package rules

import (
	"fmt"
	"net/netip"
	"net/url"
	"path"
	"slices"
	"strings"
)

type Rule struct {
	ID        string   `toml:"id"`
	Path      []string `toml:"path"`
	Query     string   `toml:"query"` // the name of a query parameter the request must have
	UserAgent []string `toml:"user_agent"`
	Method    []string `toml:"method"`
	Bait      string   `toml:"bait"`
	File      string   `toml:"file"`
	Content   []byte   `toml:"-"`
}

type Allow struct {
	IP   []string `toml:"ip"`
	Path []string `toml:"path"`
}

type glob struct {
	pattern string
	rule    int
}

type Set struct {
	rules      []Rule
	exact      map[string][]int
	globs      []glob
	allowNets  []netip.Prefix
	allowPaths []string
}

// Compile puts custom rules ahead of the built-in groups, so they win on overlap.
func Compile(custom []Rule, groups []string, allow Allow) (*Set, error) {
	s := &Set{exact: map[string][]int{}}
	s.rules = slices.Clone(custom)
	for _, name := range groups {
		group, ok := Builtin[name]
		if !ok {
			return nil, fmt.Errorf("unknown trap group %q", name)
		}
		s.rules = append(s.rules, group...)
	}
	seen := map[string]bool{}
	for i := range s.rules {
		r := &s.rules[i]
		if r.ID == "" {
			return nil, fmt.Errorf("rule %d has no id", i+1)
		}
		if seen[r.ID] {
			return nil, fmt.Errorf("duplicate rule id %q", r.ID)
		}
		seen[r.ID] = true
		if len(r.Path) == 0 && len(r.UserAgent) == 0 {
			return nil, fmt.Errorf("rule %q needs path or user_agent, otherwise it traps every visitor", r.ID)
		}
		for _, p := range r.Path {
			if err := checkPath(p); err != nil {
				return nil, fmt.Errorf("rule %q: %w", r.ID, err)
			}
			p = strings.ToLower(p)
			if strings.Contains(p, "*") {
				s.globs = append(s.globs, glob{p, i})
				continue
			}
			p = path.Clean(p)
			s.exact[p] = append(s.exact[p], i)
		}
		if strings.Trim(r.Query, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-.") != "" {
			return nil, fmt.Errorf("rule %q: query is the name of one parameter, not %q", r.ID, r.Query)
		}
		for _, ua := range r.UserAgent {
			if err := checkGlob(ua); err != nil {
				return nil, fmt.Errorf("rule %q: %w", r.ID, err)
			}
		}
		if len(r.Path) == 0 {
			s.globs = append(s.globs, glob{"*", i})
		}
	}
	for _, p := range allow.Path {
		if err := checkPath(p); err != nil {
			return nil, fmt.Errorf("allow: %w", err)
		}
		s.allowPaths = append(s.allowPaths, strings.ToLower(p))
	}
	nets, err := ParseNets(allow.IP)
	if err != nil {
		return nil, fmt.Errorf("allow: %w", err)
	}
	s.allowNets = nets
	return s, nil
}

func (s *Set) Rules() []Rule { return s.rules }

func (s *Set) Allowed(ip netip.Addr, cleanPath string) bool {
	if Contains(s.allowNets, ip) {
		return true
	}
	return slices.ContainsFunc(s.allowPaths, func(p string) bool { return Glob(p, cleanPath) })
}

// Match returns the first rule that applies, or nil. cleanPath must come from Clean and query from Query.
func (s *Set) Match(method, cleanPath, query, userAgent string) *Rule {
	best := len(s.rules)
	userAgent = strings.ToLower(userAgent)
	for _, i := range s.exact[cleanPath] {
		if i < best && s.rules[i].accepts(method, query, userAgent) {
			best = i
		}
	}
	for _, g := range s.globs {
		if g.rule >= best {
			break
		}
		if Glob(g.pattern, cleanPath) && s.rules[g.rule].accepts(method, query, userAgent) {
			best = g.rule
		}
	}
	if best == len(s.rules) {
		return nil
	}
	return &s.rules[best]
}

func (r *Rule) accepts(method, query, userAgent string) bool {
	if r.Query != "" {
		values, _ := url.ParseQuery(query) // a broken pair is left out, the rest still counts
		if !values.Has(r.Query) {
			return false
		}
	}
	if len(r.Method) > 0 && !slices.ContainsFunc(r.Method, func(m string) bool { return strings.EqualFold(m, method) }) {
		return false
	}
	if len(r.UserAgent) == 0 {
		return true
	}
	return slices.ContainsFunc(r.UserAgent, func(p string) bool { return Glob(strings.ToLower(p), userAgent) })
}

// Clean turns a raw request URI into the form rules are written in.
func Clean(uri string) string {
	raw, _, _ := strings.Cut(uri, "?")
	if decoded, err := url.PathUnescape(raw); err == nil {
		raw = decoded
	}
	return strings.ToLower(path.Clean("/" + raw))
}

// Query returns the raw query string of a request URI.
func Query(uri string) string {
	_, query, _ := strings.Cut(uri, "?")
	return query
}

// Glob supports a star at either end only: exact, prefix*, *suffix and *middle*.
// Caddy path matchers read these forms the same way.
func Glob(pattern, s string) bool {
	if pattern == "*" {
		return true
	}
	front, back := strings.HasPrefix(pattern, "*"), strings.HasSuffix(pattern, "*")
	body := strings.Trim(pattern, "*")
	switch {
	case front && back:
		return strings.Contains(s, body)
	case front:
		return strings.HasSuffix(s, body)
	case back:
		return strings.HasPrefix(s, body)
	}
	return s == pattern
}

func checkGlob(p string) error {
	body := strings.TrimSuffix(strings.TrimPrefix(p, "*"), "*")
	if body == "" {
		return fmt.Errorf("pattern %q matches everything", p)
	}
	if strings.Contains(body, "*") {
		return fmt.Errorf("pattern %q: * is allowed only at the start or end", p)
	}
	return nil
}

func checkPath(p string) error {
	if err := checkGlob(p); err != nil {
		return err
	}
	if p == "/*" {
		return fmt.Errorf("pattern %q matches everything", p)
	}
	if strings.ContainsAny(p, " \t\r\n{}\"`") {
		return fmt.Errorf("pattern %q contains characters a path cannot have", p)
	}
	if p[0] != '/' && p[0] != '*' {
		return fmt.Errorf("pattern %q must start with / or *", p)
	}
	return nil
}

func ParseNets(list []string) ([]netip.Prefix, error) {
	var nets []netip.Prefix
	for _, s := range list {
		if ip, err := netip.ParseAddr(s); err == nil {
			nets = append(nets, netip.PrefixFrom(ip.Unmap(), ip.Unmap().BitLen()))
			continue
		}
		n, err := netip.ParsePrefix(s)
		if err != nil {
			return nil, fmt.Errorf("%q is not an IP or CIDR", s)
		}
		nets = append(nets, n.Masked())
	}
	return nets, nil
}

func Contains(nets []netip.Prefix, ip netip.Addr) bool {
	return slices.ContainsFunc(nets, func(n netip.Prefix) bool { return n.Contains(ip) })
}
