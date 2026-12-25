package fieldagent

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"slices"
	"strings"
	"syscall"
)

// classify maps an error to a fixed vocabulary safe to put into a report.
func classify(err error) string {
	var dns *net.DNSError
	var alert tls.AlertError
	var cert *tls.CertificateVerificationError
	var hostErr x509.HostnameError
	var ne net.Error
	msg := err.Error()
	switch {
	case errors.Is(err, errBindFailure):
		return "probe_bind_failed"
	case errors.Is(err, errBlocked):
		return "blocked_destination"
	case errors.Is(err, errBudget):
		return "budget"
	case errors.As(err, &dns):
		return "dns"
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &ne) && ne.Timeout(), strings.Contains(msg, "timeout"):
		return "timeout"
	case errors.Is(err, syscall.ECONNREFUSED), strings.Contains(msg, "refused"):
		return "refused"
	case errors.Is(err, syscall.ECONNRESET), strings.Contains(msg, "reset by peer"), strings.Contains(msg, "forcibly closed"):
		return "reset"
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		return "eof"
	case errors.As(err, &alert), strings.Contains(msg, "tls: alert"):
		return "tls_alert"
	case errors.As(err, &cert), errors.As(err, &hostErr):
		return "tls_cert"
	case errors.Is(err, syscall.ENETUNREACH), errors.Is(err, syscall.EHOSTUNREACH), strings.Contains(msg, "unreachable"):
		return "unreachable"
	default:
		return "other"
	}
}

func median(v []int64) int64 {
	slices.Sort(v)
	return v[len(v)/2]
}
