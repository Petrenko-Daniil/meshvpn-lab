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
	"strings"
)

// Config is the per-tester file. It is not part of the repository.
type Config struct {
	// CollectorURL is https://host:port/<secret path>/.
	CollectorURL string `json:"collector_url"`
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
	u, err := url.Parse(c.CollectorURL)
	if err != nil || u.Scheme != "https" || u.Host == "" || !hexRe.MatchString(c.CertSHA256) || c.Token == "" {
		return c, errors.New("config: need https collector_url, cert_sha256 and token")
	}
	return c, nil
}

type client struct {
	cfg  Config
	http *http.Client
}

func newClient(cfg Config) *client {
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
	return &client{cfg: cfg, http: &http.Client{
		Transport:     &http.Transport{TLSClientConfig: tlsCfg},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
}

func (c *client) do(ctx context.Context, method, path string, body []byte) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(c.cfg.CollectorURL, "/")+"/"+path, bytes.NewReader(body))
	if err != nil {
		return nil, errors.New("bad collector url")
	}
	req.Header.Set("Authorization", "Bearer "+c.cfg.Token)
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

func (c *client) manifest(ctx context.Context) ([]byte, error) {
	resp, err := c.do(ctx, http.MethodGet, "manifest", nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("manifest: status %d", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, MaxManifestBytes+1))
}

// report uploads one report and returns the HTTP status.
func (c *client) report(ctx context.Context, body []byte) (int, error) {
	resp, err := c.do(ctx, http.MethodPost, "report", body)
	if err != nil {
		return 0, err
	}
	_ = resp.Body.Close()
	return resp.StatusCode, nil
}
