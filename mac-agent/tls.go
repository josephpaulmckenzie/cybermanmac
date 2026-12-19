package main

// TLS for the CybermanMac agent (part 1 of the plain-HTTP removal).
//
// The agent serves HTTPS on the same port (8765) with a self-signed ECDSA
// P-256 certificate generated on first run and stored beside config.json
// in cfgDir (~/.cybermanmac by default), both files mode 0600. Clients
// (Command Center, CybermanWatch, CybermanMac Android) pin the SHA-256
// fingerprint of the certificate DER — there is no CA and no hostname
// validation story; pinning is the trust model, same as the phone API
// and CybermanServer.
//
// Fail-closed rules:
//   - Any certificate load/generation error aborts startup. The agent
//     never silently falls back to plain HTTP and never silently
//     regenerates a certificate (that would change the fingerprint
//     clients have pinned).
//   - The ONLY plain-HTTP path is the explicit recovery switch:
//     CYBERMANMAC_HTTP_ROLLBACK=1 in the environment, or the
//     --http-rollback flag. It exists so Joseph can recover if a client
//     is not yet updated; it logs a loud warning on every start.

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"time"
)

const (
	tlsCertFile = "tls-cert.pem"
	tlsKeyFile  = "tls-key.pem"
)

// Set by main() once the transport is decided; read by handleStatus.
// Empty fingerprint + tlsEnabled=false means HTTP rollback mode.
var (
	agentTLSEnabled     bool
	agentTLSFingerprint string
)

// httpRollbackRequested reports whether the explicit recovery switch is
// set. Only the exact value "1" counts — a stray CYBERMANMAC_HTTP_ROLLBACK=0
// or =true in a plist must not silently downgrade the agent.
func httpRollbackRequested(flagValue bool) bool {
	if flagValue {
		return true
	}
	return os.Getenv("CYBERMANMAC_HTTP_ROLLBACK") == "1"
}

// certFingerprint is the pin value clients store: lowercase hex SHA-256
// of the leaf certificate DER (64 hex chars, cc-pair.sh compatible).
func certFingerprint(der []byte) string {
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:])
}

// loadOrCreateTLSConfig returns the server TLS config and the cert
// fingerprint. Existing cert+key are loaded as-is (fingerprint stable
// across restarts); a missing pair is generated once. A half-pair,
// corrupt file, or expired/not-yet-valid cert is an error — fail closed.
func loadOrCreateTLSConfig(dir string) (*tls.Config, string, error) {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, "", fmt.Errorf("tls: create config dir: %w", err)
	}
	certPath := filepath.Join(dir, tlsCertFile)
	keyPath := filepath.Join(dir, tlsKeyFile)
	_, certErr := os.Stat(certPath)
	_, keyErr := os.Stat(keyPath)
	certExists := certErr == nil
	keyExists := keyErr == nil
	switch {
	case certExists && keyExists:
		// Load existing pair below.
	case !certExists && !keyExists:
		if err := generateSelfSignedCert(certPath, keyPath); err != nil {
			return nil, "", err
		}
	default:
		return nil, "", fmt.Errorf(
			"tls: only one of %s / %s exists in %s; refusing to regenerate "+
				"(fingerprint would change). Restore the missing file, or delete "+
				"both to mint a new certificate and re-pair clients",
			tlsCertFile, tlsKeyFile, dir)
	}

	// Private key (and cert, for uniformity) must not be group/world
	// readable; tighten rather than refuse so an old umask can't wedge
	// the agent, but never serve with a loose key if chmod fails.
	for _, p := range []string{keyPath, certPath} {
		info, err := os.Stat(p)
		if err != nil {
			return nil, "", fmt.Errorf("tls: stat %s: %w", p, err)
		}
		if info.Mode().Perm()&0077 != 0 {
			if err := os.Chmod(p, 0600); err != nil {
				return nil, "", fmt.Errorf("tls: %s is mode %o and chmod 0600 failed: %w", p, info.Mode().Perm(), err)
			}
		}
	}

	pair, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return nil, "", fmt.Errorf("tls: load %s/%s: %w (fail-closed; fix or delete both files to re-pair)", tlsCertFile, tlsKeyFile, err)
	}
	if len(pair.Certificate) == 0 {
		return nil, "", fmt.Errorf("tls: %s contains no certificate", tlsCertFile)
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return nil, "", fmt.Errorf("tls: parse certificate: %w", err)
	}
	now := time.Now()
	if now.Before(leaf.NotBefore) || now.After(leaf.NotAfter) {
		return nil, "", fmt.Errorf(
			"tls: certificate is not valid now (valid %s to %s); refusing to serve "+
				"or silently regenerate — delete %s and %s in %s to mint a new one and re-pair",
			leaf.NotBefore.Format(time.RFC3339), leaf.NotAfter.Format(time.RFC3339), tlsCertFile, tlsKeyFile, dir)
	}
	pair.Leaf = leaf

	cfg := &tls.Config{
		Certificates: []tls.Certificate{pair},
		MinVersion:   tls.VersionTLS12,
		// No client certs: pairing-token auth + fingerprint pinning on
		// the client side is the model, unchanged from the HTTP agent.
	}
	return cfg, certFingerprint(pair.Certificate[0]), nil
}

func generateSelfSignedCert(certPath, keyPath string) error {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return fmt.Errorf("tls: generate ECDSA key: %w", err)
	}
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return fmt.Errorf("tls: generate serial: %w", err)
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   "CybermanMac Agent",
			Organization: []string{"CybermanMac"},
		},
		NotBefore:             now.Add(-time.Hour), // tolerate small clock skew
		NotAfter:              now.AddDate(10, 0, 0),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  false,
		DNSNames:              []string{"localhost"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
	}
	if host, err := os.Hostname(); err == nil && host != "" {
		tmpl.DNSNames = append(tmpl.DNSNames, host)
	}
	// SANs for current private/tailnet addresses. Clients pin the
	// fingerprint, so a later IP change does not break pairing; these
	// are belt-and-braces for any client that also checks names.
	for _, ip := range localIPs() {
		if parsed := net.ParseIP(ip); parsed != nil {
			tmpl.IPAddresses = append(tmpl.IPAddresses, parsed)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return fmt.Errorf("tls: create certificate: %w", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return fmt.Errorf("tls: marshal key: %w", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	// O_EXCL: never overwrite an existing pair. Key first, so a crash
	// mid-generation leaves a half-pair that fails closed with a clear
	// message instead of a cert whose key is missing/unknown.
	if err := writeFileExclusive0600(keyPath, keyPEM); err != nil {
		return fmt.Errorf("tls: write key: %w", err)
	}
	if err := writeFileExclusive0600(certPath, certPEM); err != nil {
		return fmt.Errorf("tls: write cert: %w", err)
	}
	return nil
}

func writeFileExclusive0600(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// wrapListener applies TLS when cfg is non-nil; nil is the explicit
// HTTP rollback path and returns the listener untouched.
func wrapListener(l net.Listener, cfg *tls.Config) net.Listener {
	if cfg == nil {
		return l
	}
	return tls.NewListener(l, cfg)
}
