package relay

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
)

var (
	loopbackV4Prefix = netip.MustParsePrefix("127.0.0.0/8")
	loopbackV6Addr   = netip.IPv6Loopback()
)

// DomainAllowlist enforces an explicit allowlist of exact hostnames and/or
// strict suffix wildcards ("*.example.test"). Bare wildcards are rejected.
type DomainAllowlist struct {
	exact    map[string]struct{}
	suffixes []string // stored with leading dot, e.g. ".example.test"
}

// NewDomainAllowlist constructs a validated, non-empty DomainAllowlist.
func NewDomainAllowlist(patterns []string) (*DomainAllowlist, error) {
	if len(patterns) == 0 {
		return nil, errors.New("domain allowlist must not be empty")
	}
	al := &DomainAllowlist{
		exact: make(map[string]struct{}, len(patterns)),
	}
	seenSuffix := make(map[string]struct{})
	for _, raw := range patterns {
		p := strings.TrimSpace(strings.ToLower(raw))
		if p == "" {
			return nil, errors.New("domain allowlist entry must not be empty")
		}
		if strings.HasPrefix(p, "*.") {
			base := strings.TrimPrefix(p, "*.")
			norm, err := normalizeHostName(base)
			if err != nil {
				return nil, fmt.Errorf("invalid wildcard domain %q: %w", raw, err)
			}
			if !strings.Contains(norm, ".") {
				return nil, fmt.Errorf("wildcard domain %q is too broad", raw)
			}
			suffix := "." + norm
			if _, ok := seenSuffix[suffix]; !ok {
				seenSuffix[suffix] = struct{}{}
				al.suffixes = append(al.suffixes, suffix)
			}
			continue
		}
		if strings.Contains(p, "*") {
			return nil, fmt.Errorf("invalid wildcard domain %q", raw)
		}
		norm, err := normalizeHostName(p)
		if err != nil {
			return nil, fmt.Errorf("invalid domain %q: %w", raw, err)
		}
		al.exact[norm] = struct{}{}
	}
	return al, nil
}

// Allows reports whether host matches the allowlist.
func (a *DomainAllowlist) Allows(host string) bool {
	if a == nil {
		return false
	}
	norm, err := normalizeHostName(host)
	if err != nil {
		return false
	}
	if _, ok := a.exact[norm]; ok {
		return true
	}
	for _, suffix := range a.suffixes {
		if strings.HasSuffix(norm, suffix) {
			return true
		}
	}
	return false
}

// ClientAllowlist enforces an explicit allowlist of loopback client IP prefixes.
type ClientAllowlist struct {
	prefixes []netip.Prefix
}

// NewClientAllowlist constructs a validated, non-empty ClientAllowlist.
// Every prefix must lie strictly within loopback (127.0.0.0/8 or ::1/128).
func NewClientAllowlist(prefixes []netip.Prefix) (*ClientAllowlist, error) {
	if len(prefixes) == 0 {
		return nil, errors.New("client IP allowlist must not be empty")
	}
	out := make([]netip.Prefix, 0, len(prefixes))
	for _, p := range prefixes {
		if !p.IsValid() {
			return nil, fmt.Errorf("invalid client IP prefix %q", p)
		}
		masked := p.Masked()
		if !isLoopbackPrefix(masked) {
			return nil, fmt.Errorf("client IP prefix %q must be strictly within loopback", masked)
		}
		out = append(out, masked)
	}
	return &ClientAllowlist{prefixes: out}, nil
}

// Allows reports whether addr is a loopback address permitted by the allowlist.
func (a *ClientAllowlist) Allows(addr netip.Addr) bool {
	if a == nil || !addr.IsValid() {
		return false
	}
	u := addr.Unmap()
	if !u.IsLoopback() {
		return false
	}
	for _, p := range a.prefixes {
		if p.Contains(u) {
			return true
		}
	}
	return false
}

func isLoopbackPrefix(p netip.Prefix) bool {
	addr := p.Addr()
	if addr.Is4() {
		return p.Bits() >= 8 && loopbackV4Prefix.Contains(addr)
	}
	return addr == loopbackV6Addr && p.Bits() == 128
}
