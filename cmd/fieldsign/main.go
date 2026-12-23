// Command fieldsign is the offline release tool of the field test
// (lab/fieldagent/README.md). Run it away from the collector.
//
//	fieldsign keygen -key release.key
//	fieldsign sign -key release.key -in checks.json -out data \
//	    [-build 2 -artifact windows/amd64=fieldagent.exe]
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"

	"meshvpn.local/lab/fieldagent"
)

func main() {
	if len(os.Args) < 2 {
		log.Fatal("usage: fieldsign keygen|sign")
	}
	var err error
	switch os.Args[1] {
	case "keygen":
		err = keygen(os.Args[2:])
	case "sign":
		err = sign(os.Args[2:])
	default:
		err = errors.New("unknown subcommand")
	}
	if err != nil {
		log.Fatal(err)
	}
}

func keygen(args []string) error {
	fs := flag.NewFlagSet("keygen", flag.ExitOnError)
	path := fs.String("key", "", "new private key file (required)")
	_ = fs.Parse(args)
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(*path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, werr := fmt.Fprintln(f, base64.StdEncoding.EncodeToString(priv.Seed()))
	if err := errors.Join(werr, f.Close()); err != nil {
		return err
	}
	fmt.Println("public key (pin at build time):", base64.StdEncoding.EncodeToString(pub))
	return nil
}

func loadKey(path string) (ed25519.PrivateKey, error) {
	b, err := os.ReadFile(path) //nolint:gosec // operator's own path
	if err != nil {
		return nil, err
	}
	seed, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(b)))
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, errors.New("bad key file")
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

type artifacts map[string]string

func (a artifacts) String() string { return "" }

func (a artifacts) Set(v string) error {
	platform, path, ok := strings.Cut(v, "=")
	if !ok || !strings.Contains(platform, "/") {
		return errors.New("want os/arch=path")
	}
	a[platform] = path
	return nil
}

// input is the part of a manifest written by hand.
type input struct {
	IntervalSec int                `json:"interval_sec"`
	Checks      []fieldagent.Check `json:"checks"`
	Collectors  []string           `json:"collectors,omitempty"`
}

func sign(args []string) error {
	fs := flag.NewFlagSet("sign", flag.ExitOnError)
	keyPath := fs.String("key", "", "private key file")
	in := fs.String("in", "", "JSON with interval_sec and checks")
	out := fs.String("out", "", "output data directory of the collector")
	valid := fs.Duration("valid", 72*time.Hour, "lifetime, at most 720h")
	seq := fs.Uint64("seq", 0, "sequence number; default: current Unix time")
	build := fs.Int("build", 0, "build number of the artifacts")
	arts := artifacts{}
	fs.Var(arts, "artifact", "os/arch=path of an agent binary (repeatable)")
	_ = fs.Parse(args)
	if *out == "" {
		return errors.New("-out is required")
	}
	key, err := loadKey(*keyPath)
	if err != nil {
		return err
	}
	raw, err := os.ReadFile(*in)
	if err != nil {
		return err
	}
	var spec input
	d := json.NewDecoder(strings.NewReader(string(raw)))
	d.DisallowUnknownFields()
	if err := d.Decode(&spec); err != nil {
		return fmt.Errorf("%s: %w", *in, err)
	}
	now := time.Now()
	m := fieldagent.Manifest{
		V: 1, Seq: *seq, Issued: now.Unix(), Expires: now.Add(*valid).Unix(),
		IntervalSec: spec.IntervalSec, Checks: spec.Checks, Collectors: spec.Collectors,
	}
	if m.Seq == 0 {
		m.Seq = uint64(now.Unix()) //nolint:gosec // after 1970
	}
	if err := os.MkdirAll(filepath.Join(*out, "bin"), 0o700); err != nil {
		return err
	}
	if (*build > 0) != (len(arts) > 0) {
		return errors.New("-build and -artifact go together")
	}
	if len(arts) > 0 {
		m.Update = &fieldagent.Update{Build: *build, Artifacts: map[string]fieldagent.Artifact{}}
	}
	for platform, path := range arts {
		b, err := os.ReadFile(path) //nolint:gosec // operator's own path
		if err != nil {
			return err
		}
		sum := sha256.Sum256(b)
		sha := hex.EncodeToString(sum[:])
		if err := os.WriteFile(filepath.Join(*out, "bin", sha), b, 0o600); err != nil { //nolint:gosec // operator's own path
			return err
		}
		m.Update.Artifacts[platform] = fieldagent.Artifact{SHA256: sha, Size: int64(len(b))}
	}
	env, err := fieldagent.Sign(m, key)
	if err != nil {
		return err
	}
	tmp := filepath.Join(*out, "manifest.json.tmp")
	if err := os.WriteFile(tmp, env, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, filepath.Join(*out, "manifest.json")); err != nil {
		return err
	}
	fmt.Printf("signed manifest %d, expires %s, %d checks\n", m.Seq, time.Unix(m.Expires, 0).Format(time.RFC3339), len(m.Checks))
	return nil
}
