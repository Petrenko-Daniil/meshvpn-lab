package mesh

import (
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json/badoption"
)

// Type is the outbound type name registered in the sing-box registry.
const Type = "mesh"

// Options configures the mesh outbound.
type Options struct {
	// Paths in preference order. Each path is a chain of stock outbounds;
	// hop i+1 is dialed through hop i. Detour fields inside hops are
	// overwritten by mesh.
	Paths []PathOptions `json:"paths"`
	// Probe is the end-to-end probe target reached through a path
	// (in the real system: /generate_204 on the exit's overlay address).
	Probe ProbeOptions `json:"probe"`
	// DialTimeout bounds opening a connection over one path (TCP connect and
	// TLS/Reality handshake of every hop).
	DialTimeout badoption.Duration `json:"dial_timeout,omitempty"`
	// Static disables switching: every connection uses the first path. Used
	// as the baseline in measurements.
	Static bool `json:"static,omitempty"`
	// SampleInterval is the period of the monitor loop.
	SampleInterval badoption.Duration `json:"sample_interval,omitempty"`
}

// PathOptions is one candidate path.
type PathOptions struct {
	ID   string            `json:"id"`
	Hops []option.Outbound `json:"hops"`
}

// ProbeOptions describes the HTTP probe.
type ProbeOptions struct {
	Server string `json:"server"` // host:port, dialed through the path
	Path   string `json:"path"`   // request path, e.g. /bytes?n=131072
	// MinBytes is the minimum body size for success; a deep probe
	// (≥ 64 KiB, plan v3 §2.3) catches freeze-after-N-bytes censorship.
	MinBytes int                `json:"min_bytes,omitempty"`
	Timeout  badoption.Duration `json:"timeout,omitempty"`
}
