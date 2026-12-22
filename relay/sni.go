// Package relay implements a minimal, loopback-only transparent SNI relay
// prototype for ADR-0040 §3.3 experiments.
package relay

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"strings"
)

const (
	// DefaultMaxClientHelloBytes bounds the total raw TLS record bytes buffered
	// while reassembling a ClientHello message.
	DefaultMaxClientHelloBytes = 32 * 1024

	tlsRecordHeaderLen     = 5
	tlsMaxRecordPayloadLen = 16384
	tlsContentTypeHandshk  = 0x16
	tlsHandshakeClientHell = 0x01
	tlsExtServerName       = 0x0000
	tlsExtECH              = 0xfe0d
	tlsSNIHostName         = 0x00
	tlsHandshakeHeaderLen  = 4
)

var (
	// ErrNotTLS indicates the initial record is not a TLS handshake record.
	ErrNotTLS = errors.New("not a TLS handshake record")
	// ErrRecordTooLarge indicates a TLS record or buffered ClientHello exceeded limits.
	ErrRecordTooLarge = errors.New("TLS ClientHello exceeds size limit")
	// ErrMalformedClientHello indicates the ClientHello structure is invalid.
	ErrMalformedClientHello = errors.New("malformed TLS ClientHello")
	// ErrNoSNI indicates the ClientHello did not carry a valid host_name SNI.
	ErrNoSNI = errors.New("TLS ClientHello has no SNI host_name")
)

// ClientHelloInfo contains the parsed metadata and verbatim wire bytes of a
// TLS ClientHello read from a client connection.
type ClientHelloInfo struct {
	ServerName string
	HasECH     bool
	Raw        []byte
}

// ReadClientHello reads one or more TLS handshake records from r until a full
// ClientHello handshake message is available, parses its SNI host_name, and
// returns the verbatim record bytes for replay to the upstream.
func ReadClientHello(r io.Reader, maxBytes int) (*ClientHelloInfo, error) {
	if maxBytes <= 0 {
		maxBytes = DefaultMaxClientHelloBytes
	}

	var raw []byte
	var handshake []byte
	var header [tlsRecordHeaderLen]byte

	for {
		if len(raw)+tlsRecordHeaderLen > maxBytes {
			return nil, ErrRecordTooLarge
		}
		if _, err := io.ReadFull(r, header[:]); err != nil {
			return nil, fmt.Errorf("read TLS record header: %w", err)
		}
		if header[0] != tlsContentTypeHandshk {
			return nil, ErrNotTLS
		}
		if header[1] != 0x03 || header[2] > 0x04 {
			return nil, ErrNotTLS
		}
		recLen := int(binary.BigEndian.Uint16(header[3:5]))
		if recLen == 0 || recLen > tlsMaxRecordPayloadLen {
			return nil, ErrRecordTooLarge
		}
		if len(raw)+tlsRecordHeaderLen+recLen > maxBytes {
			return nil, ErrRecordTooLarge
		}

		payloadStart := len(raw) + tlsRecordHeaderLen
		raw = append(raw, header[:]...)
		raw = append(raw, make([]byte, recLen)...)
		if _, err := io.ReadFull(r, raw[payloadStart:]); err != nil {
			return nil, fmt.Errorf("read TLS record payload: %w", err)
		}

		handshake = append(handshake, raw[payloadStart:]...)
		if len(handshake) < tlsHandshakeHeaderLen {
			continue
		}
		if handshake[0] != tlsHandshakeClientHell {
			return nil, fmt.Errorf("%w: unexpected handshake type %d", ErrMalformedClientHello, handshake[0])
		}
		msgLen := int(handshake[1])<<16 | int(handshake[2])<<8 | int(handshake[3])
		if msgLen == 0 || tlsHandshakeHeaderLen+msgLen > maxBytes {
			return nil, ErrRecordTooLarge
		}
		if len(handshake) < tlsHandshakeHeaderLen+msgLen {
			continue
		}

		sni, hasECH, err := parseClientHelloBody(handshake[tlsHandshakeHeaderLen : tlsHandshakeHeaderLen+msgLen])
		if err != nil {
			return nil, err
		}
		return &ClientHelloInfo{
			ServerName: sni,
			HasECH:     hasECH,
			Raw:        raw,
		}, nil
	}
}

func parseClientHelloBody(body []byte) (string, bool, error) {
	pos := 0
	// legacy_version (2) + random (32)
	if len(body) < 34 {
		return "", false, fmt.Errorf("%w: truncated fixed header", ErrMalformedClientHello)
	}
	pos += 34

	// session_id
	if pos+1 > len(body) {
		return "", false, fmt.Errorf("%w: missing session_id length", ErrMalformedClientHello)
	}
	sessLen := int(body[pos])
	pos++
	if sessLen > 32 || pos+sessLen > len(body) {
		return "", false, fmt.Errorf("%w: invalid session_id length", ErrMalformedClientHello)
	}
	pos += sessLen

	// cipher_suites
	if pos+2 > len(body) {
		return "", false, fmt.Errorf("%w: missing cipher_suites length", ErrMalformedClientHello)
	}
	csLen := int(binary.BigEndian.Uint16(body[pos : pos+2]))
	pos += 2
	if csLen < 2 || csLen%2 != 0 || pos+csLen > len(body) {
		return "", false, fmt.Errorf("%w: invalid cipher_suites length", ErrMalformedClientHello)
	}
	pos += csLen

	// compression_methods
	if pos+1 > len(body) {
		return "", false, fmt.Errorf("%w: missing compression_methods length", ErrMalformedClientHello)
	}
	cmLen := int(body[pos])
	pos++
	if cmLen < 1 || pos+cmLen > len(body) {
		return "", false, fmt.Errorf("%w: invalid compression_methods length", ErrMalformedClientHello)
	}
	pos += cmLen

	// No extensions present.
	if pos == len(body) {
		return "", false, ErrNoSNI
	}
	if pos+2 > len(body) {
		return "", false, fmt.Errorf("%w: missing extensions length", ErrMalformedClientHello)
	}
	extTotal := int(binary.BigEndian.Uint16(body[pos : pos+2]))
	pos += 2
	if pos+extTotal != len(body) {
		return "", false, fmt.Errorf("%w: extensions length mismatch", ErrMalformedClientHello)
	}

	var (
		sni     string
		sawSNI  bool
		hasECH  bool
		extData = body[pos:]
	)
	for len(extData) > 0 {
		if len(extData) < 4 {
			return "", false, fmt.Errorf("%w: truncated extension header", ErrMalformedClientHello)
		}
		extType := binary.BigEndian.Uint16(extData[0:2])
		extLen := int(binary.BigEndian.Uint16(extData[2:4]))
		extData = extData[4:]
		if extLen > len(extData) {
			return "", false, fmt.Errorf("%w: truncated extension body", ErrMalformedClientHello)
		}
		val := extData[:extLen]
		extData = extData[extLen:]

		switch extType {
		case tlsExtServerName:
			if sawSNI {
				return "", false, fmt.Errorf("%w: duplicate server_name extension", ErrMalformedClientHello)
			}
			sawSNI = true
			name, err := parseServerNameExt(val)
			if err != nil {
				return "", false, err
			}
			sni = name
		case tlsExtECH:
			hasECH = true
		}
	}

	if sni == "" {
		return "", hasECH, ErrNoSNI
	}
	return sni, hasECH, nil
}

func parseServerNameExt(data []byte) (string, error) {
	if len(data) < 2 {
		return "", fmt.Errorf("%w: truncated server_name list length", ErrMalformedClientHello)
	}
	listLen := int(binary.BigEndian.Uint16(data[0:2]))
	data = data[2:]
	if listLen == 0 || listLen != len(data) {
		return "", fmt.Errorf("%w: invalid server_name list length", ErrMalformedClientHello)
	}

	var hostName string
	for len(data) > 0 {
		if len(data) < 3 {
			return "", fmt.Errorf("%w: truncated server_name entry", ErrMalformedClientHello)
		}
		nameType := data[0]
		nameLen := int(binary.BigEndian.Uint16(data[1:3]))
		data = data[3:]
		if nameLen == 0 || nameLen > len(data) {
			return "", fmt.Errorf("%w: invalid server_name entry length", ErrMalformedClientHello)
		}
		entry := data[:nameLen]
		data = data[nameLen:]

		if nameType != tlsSNIHostName {
			continue
		}
		if hostName != "" {
			return "", fmt.Errorf("%w: duplicate host_name in server_name", ErrMalformedClientHello)
		}
		norm, err := normalizeHostName(string(entry))
		if err != nil {
			return "", fmt.Errorf("%w: %w", ErrMalformedClientHello, err)
		}
		hostName = norm
	}

	if hostName == "" {
		return "", ErrNoSNI
	}
	return hostName, nil
}

// normalizeHostName validates and lowercases an ASCII DNS hostname while
// rejecting IP literals, wildcards, trailing dots, and invalid labels.
func normalizeHostName(raw string) (string, error) {
	if raw == "" || len(raw) > 253 {
		return "", errors.New("invalid hostname length")
	}
	if _, err := netip.ParseAddr(raw); err == nil {
		return "", errors.New("IP literal not allowed as hostname")
	}
	s := strings.ToLower(raw)
	if strings.HasPrefix(s, ".") || strings.HasSuffix(s, ".") {
		return "", errors.New("leading or trailing dot not allowed")
	}
	labels := strings.Split(s, ".")
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 {
			return "", errors.New("invalid DNS label length")
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return "", errors.New("DNS label cannot start or end with hyphen")
		}
		for i := range len(label) {
			c := label[i]
			if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' {
				continue
			}
			return "", errors.New("invalid character in DNS label")
		}
	}
	return s, nil
}
