package service

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func writeSelfSignedCert(t *testing.T, dir string) (certFile, keyFile string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDer, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certFile = filepath.Join(dir, "cert.pem")
	keyFile = filepath.Join(dir, "key.pem")
	if err := os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDer}), 0o600); err != nil {
		t.Fatal(err)
	}
	return certFile, keyFile
}

func TestEnsureStaticSiteDirCreatesDefaultIndex(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "site")
	if err := ensureStaticSiteDir(dir); err != nil {
		t.Fatal(err)
	}
	body, err := os.ReadFile(filepath.Join(dir, "index.html"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(body), "Welcome") {
		t.Fatalf("default index.html missing placeholder content: %q", body)
	}
	// A second run must not overwrite the operator's edits.
	if err := os.WriteFile(filepath.Join(dir, "index.html"), []byte("mine"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := ensureStaticSiteDir(dir); err != nil {
		t.Fatal(err)
	}
	body, err = os.ReadFile(filepath.Join(dir, "index.html"))
	if err != nil {
		t.Fatal(err)
	}
	if string(body) != "mine" {
		t.Fatalf("existing index.html was overwritten: %q", body)
	}
}

func TestEnsureStaticSiteDirLeavesNonEmptyDirAlone(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "page.txt"), []byte("hi"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := ensureStaticSiteDir(dir); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "index.html")); !os.IsNotExist(err) {
		t.Fatalf("index.html should not be created in a non-empty directory, stat err = %v", err)
	}
}

func TestStaticSiteHandler(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "index.html"), []byte("home"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(outside, "secret.txt"), []byte("secret"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(outside, "secret.txt"), filepath.Join(root, "escape.txt")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}

	handler := staticSiteHandler(root)
	cases := []struct {
		method, path string
		wantStatus   int
		wantBody     string
	}{
		{http.MethodGet, "/", http.StatusOK, "home"},
		{http.MethodGet, "/index.html", http.StatusOK, "home"},
		{http.MethodGet, "/../secret.txt", http.StatusNotFound, ""},
		{http.MethodGet, "/sub/../../secret.txt", http.StatusNotFound, ""},
		{http.MethodGet, "/escape.txt", http.StatusNotFound, ""},
		{http.MethodGet, "/sub/", http.StatusNotFound, ""}, // no listing, no index
		{http.MethodGet, "/missing.txt", http.StatusNotFound, ""},
		{http.MethodPost, "/", http.StatusMethodNotAllowed, ""},
	}
	for _, tc := range cases {
		req := httptest.NewRequest(tc.method, tc.path, nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != tc.wantStatus {
			t.Errorf("%s %s: status = %d, want %d", tc.method, tc.path, rec.Code, tc.wantStatus)
			continue
		}
		if tc.wantBody != "" && rec.Body.String() != tc.wantBody {
			t.Errorf("%s %s: body = %q, want %q", tc.method, tc.path, rec.Body.String(), tc.wantBody)
		}
		if strings.Contains(rec.Body.String(), "secret") {
			t.Errorf("%s %s: leaked file outside root", tc.method, tc.path)
		}
	}
}

func TestStaticSiteManagerHTTPS(t *testing.T) {
	certFile, keyFile := writeSelfSignedCert(t, t.TempDir())
	dir := filepath.Join(t.TempDir(), "site")

	m := &staticSiteManager{}
	cfg := staticSiteConfig{enable: true, port: 0, dir: dir, certFile: certFile, keyFile: keyFile}
	if err := m.apply(cfg); err != nil {
		t.Fatal(err)
	}
	defer func() {
		m.mu.Lock()
		m.stopLocked()
		m.mu.Unlock()
	}()
	// Re-applying the same config is a no-op, not a restart.
	if err := m.apply(cfg); err != nil {
		t.Fatal(err)
	}

	addr := m.listener.Addr().String()
	client := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, //nolint:gosec // self-signed test cert
		},
		Timeout: 5 * time.Second,
	}
	resp, err := client.Get("https://" + addr + "/")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "Welcome") {
		t.Fatalf("GET / = %d %q, want 200 default page", resp.StatusCode, body)
	}
	if resp.TLS == nil || resp.TLS.Version < tls.VersionTLS12 {
		t.Fatalf("TLS version = %v, want >= TLS 1.2", resp.TLS)
	}
}

func TestStaticSiteManagerRequiresCertAndFreePort(t *testing.T) {
	m := &staticSiteManager{}
	err := m.apply(staticSiteConfig{enable: true, port: 0, dir: t.TempDir()})
	if err == nil || !strings.Contains(err.Error(), "panel certificate") {
		t.Fatalf("enable without cert: err = %v, want panel certificate error", err)
	}

	certFile, keyFile := writeSelfSignedCert(t, t.TempDir())
	occupied, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer occupied.Close()
	port := occupied.Addr().(*net.TCPAddr).Port
	err = m.apply(staticSiteConfig{
		enable: true, port: port, dir: t.TempDir(), certFile: certFile, keyFile: keyFile,
	})
	if err == nil || !strings.Contains(err.Error(), "listen") {
		t.Fatalf("enable on occupied port: err = %v, want listen error", err)
	}
}
