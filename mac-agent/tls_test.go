package main

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestTLSCertGenerationAndPersistence(t *testing.T) {
	dir := t.TempDir()
	cfg1, fp1, err := loadOrCreateTLSConfig(dir)
	if err != nil {
		t.Fatal(err)
	}
	if cfg1.MinVersion != tls.VersionTLS12 {
		t.Fatalf("MinVersion = %x, want TLS 1.2", cfg1.MinVersion)
	}
	if len(fp1) != 64 {
		t.Fatalf("fingerprint %q is not 64 hex chars", fp1)
	}
	if _, err := hex.DecodeString(fp1); err != nil || fp1 != strings.ToLower(fp1) {
		t.Fatalf("fingerprint %q is not lowercase hex", fp1)
	}
	// Files beside config, mode 0600, ECDSA P-256 self-signed server cert.
	for _, name := range []string{tlsCertFile, tlsKeyFile} {
		info, err := os.Stat(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0600 {
			t.Fatalf("%s mode = %o, want 0600", name, info.Mode().Perm())
		}
	}
	certPEM, _ := os.ReadFile(filepath.Join(dir, tlsCertFile))
	block, _ := pem.Decode(certPEM)
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(block.Bytes)
	if hex.EncodeToString(sum[:]) != fp1 {
		t.Fatal("fingerprint is not SHA256 of cert DER")
	}
	if leaf.PublicKeyAlgorithm != x509.ECDSA {
		t.Fatalf("public key algorithm = %v, want ECDSA", leaf.PublicKeyAlgorithm)
	}
	if leaf.ExtKeyUsage[0] != x509.ExtKeyUsageServerAuth || leaf.IsCA {
		t.Fatal("cert is not a non-CA server-auth cert")
	}
	if time.Until(leaf.NotAfter) < 9*365*24*time.Hour {
		t.Fatal("cert lifetime unexpectedly short")
	}
	// Second load: same fingerprint, files untouched (persistence).
	before, _ := os.ReadFile(filepath.Join(dir, tlsKeyFile))
	_, fp2, err := loadOrCreateTLSConfig(dir)
	if err != nil {
		t.Fatal(err)
	}
	after, _ := os.ReadFile(filepath.Join(dir, tlsKeyFile))
	if fp2 != fp1 || string(before) != string(after) {
		t.Fatal("cert/key changed across loads; fingerprint must be stable")
	}
	// Loose key permissions are tightened, not served as-is.
	if err := os.Chmod(filepath.Join(dir, tlsKeyFile), 0644); err != nil {
		t.Fatal(err)
	}
	if _, fp3, err := loadOrCreateTLSConfig(dir); err != nil || fp3 != fp1 {
		t.Fatalf("reload after chmod: fp=%q err=%v", fp3, err)
	}
	info, _ := os.Stat(filepath.Join(dir, tlsKeyFile))
	if info.Mode().Perm() != 0600 {
		t.Fatalf("key mode after tightening = %o, want 0600", info.Mode().Perm())
	}
}

func TestTLSFailClosed(t *testing.T) {
	// Half-pair: refuse, do not regenerate.
	dir := t.TempDir()
	if _, _, err := loadOrCreateTLSConfig(dir); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(dir, tlsKeyFile)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := loadOrCreateTLSConfig(dir); err == nil {
		t.Fatal("half-pair (cert only) must fail closed")
	}
	if _, err := os.Stat(filepath.Join(dir, tlsKeyFile)); !os.IsNotExist(err) {
		t.Fatal("key was silently regenerated")
	}
	// Corrupt pair: refuse.
	dir2 := t.TempDir()
	os.WriteFile(filepath.Join(dir2, tlsCertFile), []byte("not a cert"), 0600)
	os.WriteFile(filepath.Join(dir2, tlsKeyFile), []byte("not a key"), 0600)
	if _, _, err := loadOrCreateTLSConfig(dir2); err == nil {
		t.Fatal("corrupt cert/key must fail closed")
	}
}

func TestHTTPRollbackSwitch(t *testing.T) {
	t.Setenv("CYBERMANMAC_HTTP_ROLLBACK", "")
	if httpRollbackRequested(false) {
		t.Fatal("rollback on with no env/flag")
	}
	for _, v := range []string{"0", "true", "yes", " 1"} {
		t.Setenv("CYBERMANMAC_HTTP_ROLLBACK", v)
		if httpRollbackRequested(false) {
			t.Fatalf("rollback on for env value %q; only exact \"1\" counts", v)
		}
	}
	t.Setenv("CYBERMANMAC_HTTP_ROLLBACK", "1")
	if !httpRollbackRequested(false) {
		t.Fatal("rollback off with CYBERMANMAC_HTTP_ROLLBACK=1")
	}
	t.Setenv("CYBERMANMAC_HTTP_ROLLBACK", "")
	if !httpRollbackRequested(true) {
		t.Fatal("rollback off with --http-rollback flag")
	}
	// wrapListener: nil config is the plain rollback path, untouched.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	if wrapListener(ln, nil) != net.Listener(ln) {
		t.Fatal("rollback wrapListener must return the listener untouched")
	}
}

// End-to-end: real TLS handshake against the wrapped listener, pinned
// fingerprint matches, authenticated status reports it, plain HTTP and
// TLS < 1.2 are rejected, token auth still enforced over TLS.
func TestTLSHandshakeAndStatus(t *testing.T) {
	dir := t.TempDir()
	tlsCfg, fp, err := loadOrCreateTLSConfig(dir)
	if err != nil {
		t.Fatal(err)
	}
	oldCfg, oldEnabled, oldFP := cfg, agentTLSEnabled, agentTLSFingerprint
	defer func() { cfg, agentTLSEnabled, agentTLSFingerprint = oldCfg, oldEnabled, oldFP }()
	cfg = Config{TokenHash: hashToken("tls-test-token")}
	agentTLSEnabled, agentTLSFingerprint = true, fp

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: auth(handleStatus)}
	go srv.Serve(wrapListener(ln, tlsCfg))
	defer srv.Close()
	url := "https://" + ln.Addr().String() + "/api/status"

	pinned := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{
		InsecureSkipVerify: true, // pinning below replaces CA validation
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if len(rawCerts) == 0 || certFingerprint(rawCerts[0]) != fp {
				return errPinMismatch
			}
			return nil
		},
	}}}
	req, _ := http.NewRequest("GET", url, nil)
	req.Header.Set("Authorization", "Bearer tls-test-token")
	resp, err := pinned.Do(req)
	if err != nil {
		t.Fatalf("pinned TLS request failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("status = %d, body %s", resp.StatusCode, body)
	}
	if resp.TLS == nil || resp.TLS.Version < tls.VersionTLS12 {
		t.Fatal("negotiated TLS version below 1.2")
	}
	var status map[string]any
	if err := json.Unmarshal(body, &status); err != nil {
		t.Fatal(err)
	}
	if status["tlsEnabled"] != true || status["tlsFingerprint"] != fp || status["version"] != version {
		t.Fatalf("status transport fields wrong: %v", status)
	}
	// No token over TLS: still 401.
	resp2, err := pinned.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	resp2.Body.Close()
	if resp2.StatusCode != 401 {
		t.Fatalf("unauthenticated TLS status = %d, want 401", resp2.StatusCode)
	}
	// Wrong pin: handshake rejected.
	badPin := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{
		InsecureSkipVerify: true,
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if certFingerprint(rawCerts[0]) != strings.Repeat("0", 64) {
				return errPinMismatch
			}
			return nil
		},
	}}}
	if _, err := badPin.Get(url); err == nil {
		t.Fatal("wrong fingerprint pin was accepted")
	}
	// TLS 1.1 client: rejected by MinVersion.
	old := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{
		InsecureSkipVerify: true, MaxVersion: tls.VersionTLS11,
	}}}
	if _, err := old.Get(url); err == nil {
		t.Fatal("TLS 1.1 client was accepted")
	}
	// Plain HTTP to the TLS port: Go's TLS listener answers 400 with a
	// fixed warning and never reaches the handler — no status JSON, no
	// auth bypass.
	plain := &http.Client{Timeout: 3 * time.Second}
	resp3, err := plain.Get("http://" + ln.Addr().String() + "/api/status")
	if err == nil {
		body3, _ := io.ReadAll(resp3.Body)
		resp3.Body.Close()
		if resp3.StatusCode == 200 || strings.Contains(string(body3), "tlsFingerprint") {
			t.Fatalf("plain HTTP reached the API: %d %s", resp3.StatusCode, body3)
		}
	}
}

var errPinMismatch = &pinError{"fingerprint pin mismatch"}

type pinError struct{ msg string }

func (e *pinError) Error() string { return e.msg }
