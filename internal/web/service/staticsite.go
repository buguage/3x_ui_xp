package service

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/mhsanaei/3x-ui/v3/internal/logger"
)

// The built-in static site is a small HTTPS file server bound to 127.0.0.1
// only. It exists to sit behind a REALITY inbound as its target/dest, so it
// must terminate TLS (1.2+, HTTP/2 via ALPN) with the panel certificate —
// the certificate has to cover the inbound's SNI. There is deliberately no
// plain-HTTP fallback: a REALITY target that cannot complete the TLS
// handshake is worse than a clear error at save/start time.

type staticSiteConfig struct {
	enable   bool
	port     int
	dir      string
	certFile string
	keyFile  string
}

type staticSiteManager struct {
	mu       sync.Mutex
	server   *http.Server
	listener net.Listener
	cfg      staticSiteConfig
}

var staticSite = &staticSiteManager{}

// ReloadStaticSite re-reads the static site settings and restarts only the
// static site server to match. It is a no-op when the effective config is
// unchanged (certificate rotation is picked up per-handshake instead). A
// start failure — missing panel certificate, port already in use, unusable
// directory — is returned to the caller and logged; the panel and Xray are
// never touched.
func ReloadStaticSite() error {
	var s SettingService
	enable, err := s.GetStaticSiteEnable()
	if err != nil {
		return err
	}
	cfg := staticSiteConfig{enable: enable}
	if enable {
		if cfg.port, err = s.GetStaticSitePort(); err != nil {
			return err
		}
		if cfg.dir, err = s.GetStaticSiteDir(); err != nil {
			return err
		}
		if cfg.certFile, err = s.GetCertFile(); err != nil {
			return err
		}
		if cfg.keyFile, err = s.GetKeyFile(); err != nil {
			return err
		}
	}
	return staticSite.apply(cfg)
}

// StopStaticSite shuts the static site server down, if running.
func StopStaticSite() {
	staticSite.mu.Lock()
	defer staticSite.mu.Unlock()
	staticSite.stopLocked()
}

func (m *staticSiteManager) apply(cfg staticSiteConfig) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if !cfg.enable {
		m.stopLocked()
		m.cfg = cfg
		return nil
	}
	if m.server != nil && m.cfg == cfg {
		return nil
	}
	if cfg.certFile == "" || cfg.keyFile == "" {
		m.stopLocked()
		m.cfg = cfg
		err := errors.New("static site requires the panel certificate: set webCertFile and webKeyFile first")
		logger.Error("Static site not started:", err)
		return err
	}
	if err := ensureStaticSiteDir(cfg.dir); err != nil {
		m.stopLocked()
		m.cfg = cfg
		logger.Error("Static site not started:", err)
		return err
	}
	reloader, err := newCertReloader(cfg.certFile, cfg.keyFile)
	if err != nil {
		m.stopLocked()
		m.cfg = cfg
		err = fmt.Errorf("static site: load panel certificate: %w", err)
		logger.Error("Static site not started:", err)
		return err
	}

	// Bind before stopping the old server is not possible on the same port,
	// so stop first; a bind failure then leaves the site down (reported to
	// the caller) rather than silently serving a stale config.
	m.stopLocked()
	listener, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp",
		net.JoinHostPort("127.0.0.1", strconv.Itoa(cfg.port)))
	if err != nil {
		m.cfg = cfg
		err = fmt.Errorf("static site: listen on 127.0.0.1:%d: %w", cfg.port, err)
		logger.Error("Static site not started:", err)
		return err
	}

	server := &http.Server{
		Handler: staticSiteHandler(cfg.dir),
		TLSConfig: &tls.Config{
			MinVersion:     tls.VersionTLS12,
			NextProtos:     []string{"h2", "http/1.1"},
			GetCertificate: reloader.getCertificate,
		},
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
	m.server = server
	m.listener = listener
	m.cfg = cfg
	// ServeTLS with empty cert/key paths uses TLSConfig.GetCertificate and
	// enables HTTP/2; the listener is already bound so port conflicts were
	// reported synchronously above.
	go func() {
		if err := server.ServeTLS(listener, "", ""); err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Error("Static site server stopped unexpectedly:", err)
		}
	}()
	logger.Info("Static site running HTTPS on", listener.Addr(), "serving", cfg.dir)
	return nil
}

func (m *staticSiteManager) stopLocked() {
	if m.server == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := m.server.Shutdown(ctx); err != nil {
		_ = m.server.Close()
	}
	m.server = nil
	m.listener = nil
}

// ensureStaticSiteDir creates the document root if needed and drops a
// placeholder index.html into an empty directory. Existing files are never
// modified or overwritten.
func ensureStaticSiteDir(dir string) error {
	if strings.TrimSpace(dir) == "" {
		return errors.New("static site directory is empty")
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("static site: create directory %s: %w", dir, err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return fmt.Errorf("static site: read directory %s: %w", dir, err)
	}
	if len(entries) > 0 {
		return nil
	}
	index := filepath.Join(dir, "index.html")
	f, err := os.OpenFile(index, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return nil
		}
		return fmt.Errorf("static site: create default index.html: %w", err)
	}
	defer f.Close()
	if _, err := f.WriteString(defaultStaticSiteIndex); err != nil {
		return fmt.Errorf("static site: write default index.html: %w", err)
	}
	return nil
}

const defaultStaticSiteIndex = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Welcome</title>
<style>
  body { font-family: system-ui, sans-serif; margin: 0; min-height: 100vh;
         display: grid; place-items: center; background: #f7f7f5; color: #222; }
  main { text-align: center; padding: 2rem; }
  h1 { font-weight: 600; }
  p { color: #666; }
</style>
</head>
<body>
<main>
  <h1>Welcome</h1>
  <p>This site is under construction.</p>
</main>
</body>
</html>
`

// certReloader serves the panel certificate and reloads it when the files
// change on disk (mtime or size), so certificate renewal does not need a
// static site restart. A failed reload keeps serving the previous
// certificate and logs the error.
type certReloader struct {
	certFile string
	keyFile  string

	mu       sync.Mutex
	cert     *tls.Certificate
	certMod  time.Time
	keyMod   time.Time
	certSize int64
	keySize  int64
}

func newCertReloader(certFile, keyFile string) (*certReloader, error) {
	r := &certReloader{certFile: certFile, keyFile: keyFile}
	if err := r.reload(); err != nil {
		return nil, err
	}
	return r, nil
}

func (r *certReloader) reload() error {
	cert, err := tls.LoadX509KeyPair(r.certFile, r.keyFile)
	if err != nil {
		return err
	}
	certInfo, err := os.Stat(r.certFile)
	if err != nil {
		return err
	}
	keyInfo, err := os.Stat(r.keyFile)
	if err != nil {
		return err
	}
	r.cert = &cert
	r.certMod, r.certSize = certInfo.ModTime(), certInfo.Size()
	r.keyMod, r.keySize = keyInfo.ModTime(), keyInfo.Size()
	return nil
}

func (r *certReloader) getCertificate(_ *tls.ClientHelloInfo) (*tls.Certificate, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	certInfo, certErr := os.Stat(r.certFile)
	keyInfo, keyErr := os.Stat(r.keyFile)
	if certErr == nil && keyErr == nil &&
		(!certInfo.ModTime().Equal(r.certMod) || certInfo.Size() != r.certSize ||
			!keyInfo.ModTime().Equal(r.keyMod) || keyInfo.Size() != r.keySize) {
		if err := r.reload(); err != nil {
			logger.Error("Static site: reload panel certificate failed, keeping previous:", err)
		} else {
			logger.Info("Static site: panel certificate reloaded")
		}
	}
	if r.cert == nil {
		return nil, errors.New("static site: no certificate loaded")
	}
	return r.cert, nil
}

// staticSiteHandler serves files under root. Directory listings are off (a
// directory without index.html is a 404), and both lexical traversal (../)
// and symlink escapes out of root are refused with 404.
func staticSiteHandler(root string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("X-Content-Type-Options", "nosniff")

		clean := path.Clean("/" + r.URL.Path)
		target := filepath.Join(root, filepath.FromSlash(clean))
		if !withinDir(root, target) {
			http.NotFound(w, r)
			return
		}
		info, err := os.Stat(target)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		if info.IsDir() {
			target = filepath.Join(target, "index.html")
			info, err = os.Stat(target)
			if err != nil || info.IsDir() {
				http.NotFound(w, r)
				return
			}
		}
		// Resolve symlinks on both sides so a link inside the root cannot
		// escape it; a root that is itself a symlink keeps working.
		resolvedRoot, err := filepath.EvalSymlinks(root)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		resolvedTarget, err := filepath.EvalSymlinks(target)
		if err != nil || !withinDir(resolvedRoot, resolvedTarget) {
			http.NotFound(w, r)
			return
		}
		f, err := os.Open(resolvedTarget)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		defer f.Close()
		http.ServeContent(w, r, filepath.Base(resolvedTarget), info.ModTime(), f)
	})
}

// withinDir reports whether target is root itself or inside it. Both paths
// are made absolute and cleaned first; the comparison is lexical, symlink
// resolution is the caller's job.
func withinDir(root, target string) bool {
	rootAbs, err := filepath.Abs(root)
	if err != nil {
		return false
	}
	targetAbs, err := filepath.Abs(target)
	if err != nil {
		return false
	}
	rel, err := filepath.Rel(rootAbs, targetAbs)
	if err != nil {
		return false
	}
	return rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)))
}
