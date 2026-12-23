package fieldagent

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// Hard limits. They are compiled in: a signed manifest cannot exceed them.
const (
	MaxManifestBytes = 256 << 10
	MaxLifetime      = 30 * 24 * time.Hour
	MaxClockSkew     = 24 * time.Hour
	MinInterval      = 15 * time.Minute
	MaxInterval      = 24 * time.Hour
	MaxChecks        = 50
	MaxAttempts      = 10
	MaxCheckTimeout  = 30 * time.Second
	MaxCheckBytes    = 20 << 20
	MaxRunBytes      = 50 << 20
	MaxDayBytes      = 500 << 20
	MaxRunDuration   = 5 * time.Minute
	Concurrency      = 4
	MaxBinaryBytes   = 100 << 20
	MaxCollectors    = 5
)

// Check types.
const (
	CheckTCP    = "tcp"
	CheckTLS    = "tls"
	CheckUDP    = "udp"
	CheckQUIC   = "quic"
	CheckHTTPS  = "https"
	CheckTunnel = "tunnel"
)

const signDomain = "meshvpn-fieldtest-manifest-v1\x00"

// Envelope is the signed form of a manifest.
type Envelope struct {
	Payload []byte `json:"payload"`
	Sig     []byte `json:"sig"`
}

// Manifest is the signed instruction set.
type Manifest struct {
	V           int     `json:"v"`
	Seq         uint64  `json:"seq"`
	Issued      int64   `json:"issued"`
	Expires     int64   `json:"expires"`
	IntervalSec int     `json:"interval_sec"`
	Checks      []Check `json:"checks"`
	Update      *Update `json:"update,omitempty"`
	// Collectors are further collector base URLs, tried after the ones in the
	// tester file. The certificate pin and token stay the same.
	Collectors []string `json:"collectors,omitempty"`
}

// Check is one typed network probe.
type Check struct {
	ID   string `json:"id"`
	Type string `json:"type"`
	// Addr is host:port (tcp, tls, udp, quic; optional dial override for https
	// and tunnel, where it must be ip:port).
	Addr string   `json:"addr,omitempty"`
	SNI  string   `json:"sni,omitempty"`
	ALPN []string `json:"alpn,omitempty"`
	// URL is the download target (https: https only; tunnel: http or https).
	URL       string `json:"url,omitempty"`
	Count     int    `json:"count,omitempty"`
	TimeoutMS int    `json:"timeout_ms,omitempty"`
	MaxBytes  int64  `json:"max_bytes,omitempty"`
	// Insecure skips certificate verification of an https download.
	Insecure bool  `json:"insecure,omitempty"`
	Node     *Node `json:"node,omitempty"`

	// unsupported marks a check this build does not understand: it is
	// reported as such and never run.
	unsupported bool
}

// Node is the typed node profile of a tunnel check. Raw engine configuration
// is deliberately not accepted: it could name files or helper programs.
type Node struct {
	Protocol         string `json:"protocol"` // vless, trojan, hysteria2, shadowsocks
	Server           string `json:"server"`   // IP literal
	Port             uint16 `json:"port"`
	Secret           string `json:"secret"`           // uuid or password
	Method           string `json:"method,omitempty"` // shadowsocks
	Flow             string `json:"flow,omitempty"`   // vless
	SNI              string `json:"sni,omitempty"`
	Fingerprint      string `json:"fingerprint,omitempty"`
	RealityPublicKey string `json:"reality_public_key,omitempty"`
	RealityShortID   string `json:"reality_short_id,omitempty"`
	Insecure         bool   `json:"insecure,omitempty"`
	ObfsPassword     string `json:"obfs_password,omitempty"` // hysteria2 salamander
}

// Update names a newer agent build.
type Update struct {
	Build     int                 `json:"build"`
	Artifacts map[string]Artifact `json:"artifacts"` // key "os/arch"
}

// Artifact is one binary, served as bin/<sha256>.
type Artifact struct {
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}

// Sign validates m and returns the signed envelope.
func Sign(m Manifest, key ed25519.PrivateKey) ([]byte, error) {
	if err := m.Validate(); err != nil {
		return nil, err
	}
	payload, err := json.Marshal(m)
	if err != nil {
		return nil, err
	}
	out, err := json.Marshal(Envelope{Payload: payload, Sig: ed25519.Sign(key, append([]byte(signDomain), payload...))})
	if err != nil {
		return nil, err
	}
	if len(out) > MaxManifestBytes {
		return nil, errors.New("manifest too large")
	}
	return out, nil
}

// Errors returned by Open.
var (
	ErrSignature = errors.New("manifest: bad signature")
	ErrExpired   = errors.New("manifest: expired or not yet valid")
)

// Open verifies the signature, then decodes the manifest at now. It also
// returns the hex SHA-256 of the payload.
//
// Everything that is not needed to keep updating is decoded leniently: a build
// that rejected a newer manifest as a whole could never receive the update
// that teaches it the new content.
func Open(data []byte, keys []ed25519.PublicKey, now time.Time) (Manifest, string, error) {
	m, hash, err := verify(data, keys)
	if err != nil {
		return m, "", err
	}
	if now.Unix() >= m.Expires || time.Unix(m.Issued, 0).Sub(now) > MaxClockSkew {
		return m, "", ErrExpired
	}
	return m, hash, nil
}

// verify is Open without the clock. The envelope format itself is frozen.
func verify(data []byte, keys []ed25519.PublicKey) (Manifest, string, error) {
	var m Manifest
	if len(data) > MaxManifestBytes {
		return m, "", errors.New("manifest too large")
	}
	var env Envelope
	if err := strictJSON(data, &env); err != nil {
		return m, "", fmt.Errorf("manifest: %w", err)
	}
	signed := append([]byte(signDomain), env.Payload...)
	ok := false
	for _, k := range keys {
		ok = ok || (len(k) == ed25519.PublicKeySize && ed25519.Verify(k, signed, env.Sig))
	}
	if !ok {
		return m, "", ErrSignature
	}
	m, err := decode(env.Payload)
	if err != nil {
		return m, "", err
	}
	sum := sha256.Sum256(env.Payload)
	return m, hex.EncodeToString(sum[:]), nil
}

// decode reads a signed payload. Unknown top-level fields are ignored; a check
// with an unknown field, type or value is kept but marked unsupported.
func decode(payload []byte) (Manifest, error) {
	var raw struct {
		V           int               `json:"v"`
		Seq         uint64            `json:"seq"`
		Issued      int64             `json:"issued"`
		Expires     int64             `json:"expires"`
		IntervalSec int               `json:"interval_sec"`
		Checks      []json.RawMessage `json:"checks"`
		Update      json.RawMessage   `json:"update"`
		Collectors  []string          `json:"collectors"`
	}
	if err := json.Unmarshal(payload, &raw); err != nil {
		return Manifest{}, fmt.Errorf("manifest: %w", err)
	}
	m := Manifest{V: raw.V, Seq: raw.Seq, Issued: raw.Issued, Expires: raw.Expires}
	if err := m.validateHead(); err != nil {
		return Manifest{}, err
	}
	iv := min(max(time.Duration(raw.IntervalSec)*time.Second, MinInterval), MaxInterval)
	m.IntervalSec = int(iv / time.Second)
	seen := map[string]bool{}
	for _, b := range raw.Checks[:min(len(raw.Checks), MaxChecks)] {
		var c Check
		err := strictJSON(b, &c)
		if err != nil {
			var head struct {
				ID   string `json:"id"`
				Type string `json:"type"`
			}
			_ = json.Unmarshal(b, &head)
			c = Check{ID: head.ID, Type: head.Type}
		}
		if !idRe.MatchString(c.ID) || seen[c.ID] {
			continue // it could not even be named in a report
		}
		seen[c.ID] = true
		c.unsupported = err != nil || c.validate() != nil
		if len(c.Type) > 32 {
			c.Type = c.Type[:32]
		}
		m.Checks = append(m.Checks, c)
	}
	var u Update
	if len(raw.Update) > 0 && json.Unmarshal(raw.Update, &u) == nil && u.Build > 0 {
		for p, a := range u.Artifacts {
			if !a.valid() {
				delete(u.Artifacts, p)
			}
		}
		if len(u.Artifacts) > 0 {
			m.Update = &u
		}
	}
	for _, c := range raw.Collectors {
		if validCollector(c) && len(m.Collectors) < MaxCollectors {
			m.Collectors = append(m.Collectors, c)
		}
	}
	return m, nil
}

func strictJSON(data []byte, v any) error {
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		return err
	}
	if _, err := d.Token(); err != io.EOF {
		return errors.New("trailing data")
	}
	return nil
}

var (
	idRe  = regexp.MustCompile(`^[a-zA-Z0-9._-]{1,64}$`)
	hexRe = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

func (m Manifest) validateHead() error {
	if m.V != 1 || m.Seq == 0 {
		return errors.New("manifest: bad version or sequence")
	}
	if m.Expires <= m.Issued || time.Duration(m.Expires-m.Issued)*time.Second > MaxLifetime {
		return errors.New("manifest: lifetime must be positive and at most 30 days")
	}
	return nil
}

func (a Artifact) valid() bool {
	return hexRe.MatchString(a.SHA256) && a.Size > 0 && a.Size <= MaxBinaryBytes
}

func validCollector(s string) bool {
	u, err := url.Parse(s)
	return err == nil && u.Scheme == "https" && u.Host != "" && len(s) <= 2048
}

// Validate is the strict check of the signing side.
func (m Manifest) Validate() error {
	if err := m.validateHead(); err != nil {
		return err
	}
	if len(m.Collectors) > MaxCollectors {
		return errors.New("manifest: too many collectors")
	}
	for _, c := range m.Collectors {
		if !validCollector(c) {
			return errors.New("manifest: collectors must be https URLs")
		}
	}
	iv := time.Duration(m.IntervalSec) * time.Second
	if iv < MinInterval || iv > MaxInterval {
		return fmt.Errorf("manifest: interval must be within %v..%v", MinInterval, MaxInterval)
	}
	if len(m.Checks) > MaxChecks {
		return errors.New("manifest: too many checks")
	}
	seen := map[string]bool{}
	for _, c := range m.Checks {
		if !idRe.MatchString(c.ID) || seen[c.ID] {
			return fmt.Errorf("manifest: bad or duplicate check id %q", c.ID)
		}
		seen[c.ID] = true
		if err := c.validate(); err != nil {
			return fmt.Errorf("manifest: check %s: %w", c.ID, err)
		}
	}
	if u := m.Update; u != nil {
		if u.Build <= 0 || len(u.Artifacts) == 0 {
			return errors.New("manifest: bad update")
		}
		for p, a := range u.Artifacts {
			if !a.valid() {
				return fmt.Errorf("manifest: bad artifact %q", p)
			}
		}
	}
	return nil
}

func (c Check) validate() error {
	if c.Count < 0 || c.Count > MaxAttempts {
		return errors.New("count out of range")
	}
	if c.TimeoutMS < 0 || time.Duration(c.TimeoutMS)*time.Millisecond > MaxCheckTimeout {
		return errors.New("timeout out of range")
	}
	if c.MaxBytes < 0 || c.MaxBytes > MaxCheckBytes {
		return errors.New("max_bytes out of range")
	}
	if len(c.SNI) > 253 || len(c.ALPN) > 4 || len(c.Addr) > 260 || len(c.URL) > 2048 {
		return errors.New("field too long")
	}
	switch c.Type {
	case CheckTCP, CheckTLS, CheckUDP, CheckQUIC:
		if c.Addr == "" {
			return errors.New("addr required")
		}
	case CheckHTTPS:
		if !strings.HasPrefix(c.URL, "https://") || c.MaxBytes == 0 {
			return errors.New("https url and max_bytes required")
		}
	case CheckTunnel:
		if c.Node == nil || c.MaxBytes == 0 ||
			(!strings.HasPrefix(c.URL, "https://") && !strings.HasPrefix(c.URL, "http://")) {
			return errors.New("node, url and max_bytes required")
		}
		if _, err := c.tunnelDest(); err != nil {
			return errors.New("tunnel: addr or the url host must be an IP literal")
		}
		return c.Node.validate()
	default:
		return fmt.Errorf("unknown type %q", c.Type)
	}
	return nil
}

// ParsePublicKeys decodes a comma-separated list of base64 ed25519 keys (more
// than one allows key rotation).
func ParsePublicKeys(s string) ([]ed25519.PublicKey, error) {
	var keys []ed25519.PublicKey
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p == "" {
			continue
		}
		b, err := base64.StdEncoding.DecodeString(p)
		if err != nil || len(b) != ed25519.PublicKeySize {
			return nil, errors.New("bad release public key")
		}
		keys = append(keys, ed25519.PublicKey(b))
	}
	if len(keys) == 0 {
		return nil, errors.New("no release public key pinned in this build")
	}
	return keys, nil
}
