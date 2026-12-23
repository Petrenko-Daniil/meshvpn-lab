package fieldagent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Config is the per-tester file. It is not part of the repository.
type Config struct {
	// CollectorURL is https://host:port/<secret path>/.
	CollectorURL string `json:"collector_url"`
	// FallbackURLs are tried in order when CollectorURL does not answer.
	FallbackURLs []string `json:"fallback_urls,omitempty"`
	// CertSHA256 pins the collector's TLS certificate (hex of the DER hash).
	CertSHA256 string `json:"cert_sha256"`
	Token      string `json:"token"`
}

// LoadConfig reads and checks a tester file.
func LoadConfig(path string) (Config, error) {
	var c Config
	b, err := os.ReadFile(path) //nolint:gosec // tester file
	if err != nil {
		return c, err
	}
	if err := strictJSON(bytes.TrimPrefix(b, []byte("\ufeff")), &c); err != nil {
		return c, fmt.Errorf("config: %w", err)
	}
	bad := slices.ContainsFunc(c.FallbackURLs, func(u string) bool { return !validCollector(u) })
	if bad || !validCollector(c.CollectorURL) || !hexRe.MatchString(c.CertSHA256) || c.Token == "" {
		return c, errors.New("config: need https collector_url, cert_sha256 and token")
	}
	return c, nil
}

// urlTimeout bounds one collector address, so that a silently dropped one
// leaves time for the next.
const urlTimeout = 20 * time.Second

type client struct {
	cfg  Config
	urls []string
	base string // the address that answered last
	http *http.Client
}

func newClient(cfg Config, extra []string) *client {
	tlsCfg := &tls.Config{
		MinVersion:         tls.VersionTLS13,
		InsecureSkipVerify: true, //nolint:gosec // replaced by the exact certificate pin below
		VerifyConnection: func(st tls.ConnectionState) error {
			if len(st.PeerCertificates) == 0 {
				return errors.New("no certificate")
			}
			sum := sha256.Sum256(st.PeerCertificates[0].Raw)
			if hex.EncodeToString(sum[:]) != cfg.CertSHA256 {
				return errors.New("collector certificate does not match the pin")
			}
			return nil
		},
	}
	var urls []string
	for _, u := range append(append([]string{cfg.CollectorURL}, cfg.FallbackURLs...), extra...) {
		if !slices.Contains(urls, u) {
			urls = append(urls, u)
		}
	}
	return &client{cfg: cfg, urls: urls, base: urls[0], http: &http.Client{
		Transport:     &http.Transport{TLSClientConfig: tlsCfg},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
}

func (c *client) do(ctx context.Context, method, base, path string, body []byte, from int64) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(base, "/")+"/"+path, bytes.NewReader(body))
	if err != nil {
		return nil, errors.New("bad collector url")
	}
	req.Header.Set("Authorization", "Bearer "+c.cfg.Token)
	if from > 0 {
		req.Header.Set("Range", "bytes="+strconv.FormatInt(from, 10)+"-")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		// url.Error repeats the secret path; keep it out of the log.
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return nil, err
	}
	return resp, nil
}

// manifest asks each address in turn until accept takes an answer. serverTime
// is the collector's clock (zero if unknown): the tester's may be wrong.
func (c *client) manifest(ctx context.Context, accept func(data []byte, serverTime time.Time) error) error {
	var errs []error
	for i, base := range c.urls {
		err := func() error {
			ctx, cancel := context.WithTimeout(ctx, urlTimeout)
			defer cancel()
			resp, err := c.do(ctx, http.MethodGet, base, "manifest", nil, 0)
			if err != nil {
				return err
			}
			defer func() { _ = resp.Body.Close() }()
			if resp.StatusCode != http.StatusOK {
				return fmt.Errorf("manifest: status %d", resp.StatusCode)
			}
			data, err := io.ReadAll(io.LimitReader(resp.Body, MaxManifestBytes+1))
			if err != nil {
				return err
			}
			date, _ := http.ParseTime(resp.Header.Get("Date"))
			return accept(data, date)
		}()
		if err == nil {
			c.base = base
			return nil
		}
		errs = append(errs, fmt.Errorf("address %d: %w", i+1, err))
	}
	return errors.Join(errs...)
}

// report uploads one report and returns the HTTP status.
func (c *client) report(ctx context.Context, body []byte) (int, error) {
	resp, err := c.do(ctx, http.MethodPost, c.base, "report", body, 0)
	if err != nil {
		return 0, err
	}
	_ = resp.Body.Close()
	return resp.StatusCode, nil
}
