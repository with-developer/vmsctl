package server

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"os"
	"sync"
	"time"
)

// ListenConfig says where and how the server listens.
type ListenConfig struct {
	Addr string
	// CertFile and KeyFile are the certificate to serve. When both are empty and TLS is
	// not off, a self-signed certificate is made in GeneratedDir (and reused after that).
	CertFile, KeyFile string
	GeneratedDir      string
	// PlainHTTP serves without TLS. Only a loopback address may do so, unless BehindProxy.
	PlainHTTP, BehindProxy bool
	// testGrace and testDrain, when not 0, replace in tests defaultStopGrace and defaultStopDrain.
	testGrace, testDrain time.Duration
}

const (
	// defaultStopGrace is how long a stop lets the requests in progress end by themselves.
	defaultStopGrace = 10 * time.Second
	// defaultStopDrain is how long a stop then waits for the handlers of the requests it cut off to return. Closing their
	// connections makes them return soon: a handler reading the body gets an error, and one at its database work sees its
	// context end. The bound is for a handler that does not, and it is also the time left to the writes that run without
	// the request's context (an audit row, finishing a job), which are short.
	defaultStopDrain = 5 * time.Second
)

// SPKIPin is the pin of a certificate's public key, as `vmsctl push --pin` takes it.
func SPKIPin(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	return "sha256/" + base64.StdEncoding.EncodeToString(sum[:])
}

// Validate refuses the options that Serve cannot serve with: some that do not go together, an address that is none, a
// certificate that cannot be loaded. A command calls it before it makes the database.
func (lc ListenConfig) Validate() error {
	if lc.Addr != "" { // an empty one is any free port, as net.Listen reads it
		_, port, err := net.SplitHostPort(lc.Addr)
		if err == nil {
			_, err = net.LookupPort("tcp", port)
		}
		if err != nil {
			return fmt.Errorf("the address to listen on: %w (such as 127.0.0.1:8443, or :8443 for every address)", err)
		}
	}
	if lc.PlainHTTP && !isLoopback(lc.Addr) && !lc.BehindProxy {
		return errors.New("plain HTTP is only allowed on a loopback address, or behind a TLS proxy with --behind-proxy")
	}
	if lc.PlainHTTP || (lc.CertFile == "" && lc.KeyFile == "") {
		return nil
	}
	if lc.CertFile == "" || lc.KeyFile == "" {
		return errors.New("--tls-cert and --tls-key go together")
	}
	_, err := tls.LoadX509KeyPair(lc.CertFile, lc.KeyFile)
	return err
}

func isLoopback(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// Serve listens and serves until ctx ends. onReady is called with the address and, when
// TLS is on, the pin of the certificate.
func (s *Server) Serve(ctx context.Context, lc ListenConfig, onReady func(addr, pin string)) error {
	if err := lc.Validate(); err != nil {
		return err
	}
	srv := &http.Server{
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}
	pin := ""
	if !lc.PlainHTTP {
		cert, err := loadOrCreateCertificate(lc)
		if err != nil {
			return err
		}
		leaf, err := x509.ParseCertificate(cert.Certificate[0])
		if err != nil {
			return err
		}
		pin = SPKIPin(leaf)
		srv.TLSConfig = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	}
	ln, err := net.Listen("tcp", lc.Addr) //nolint:forbidigo // the fleet server listens; scanning packages cannot import this one (ADR 0010)
	if err != nil {
		return err
	}
	if onReady != nil {
		onReady(ln.Addr().String(), pin)
	}
	grace, drain := defaultStopGrace, defaultStopDrain
	if lc.testGrace > 0 {
		grace = lc.testGrace
	}
	if lc.testDrain > 0 {
		drain = lc.testDrain
	}
	return serveUntil(ctx, srv, s.Handler(), ln, !lc.PlainHTTP, grace, drain)
}

// serveUntil serves h on ln until ctx ends or serving fails, and returns only once no handler runs any more, or once it
// has given up waiting for them: the caller closes the store after it, and a handler still running would meet a closed
// database half way.
//
// A stop lets the requests in progress end by themselves for grace (http.Server.Shutdown). Then it closes their
// connections, which fails the reading of their bodies and cancels their contexts, and waits up to drain for their
// handlers to return: a request cut off this way is refused (an upload's transaction is rolled back), not stored in
// part. Requests that come after that are refused without reaching h.
func serveUntil(ctx context.Context, srv *http.Server, h http.Handler, ln net.Listener, useTLS bool, grace, drain time.Duration) error {
	reqs := &inflight{}
	srv.Handler = reqs.track(h)
	// The requests that wait for nothing but time (an agent's long poll) end when the stop begins, rather than hold it
	// for the whole grace. Shutdown runs this once its listeners are closed, so a poll that ends cannot come back.
	stopping := make(chan struct{})
	srv.BaseContext = func(net.Listener) context.Context {
		return context.WithValue(context.Background(), stoppingKey{}, (<-chan struct{})(stopping))
	}
	srv.RegisterOnShutdown(sync.OnceFunc(func() { close(stopping) }))
	errc := make(chan error, 1)
	go func() {
		if useTLS {
			errc <- srv.ServeTLS(ln, "", "")
		} else {
			errc <- srv.Serve(ln)
		}
	}()
	var err error
	select {
	case <-ctx.Done():
	case err = <-errc:
		if errors.Is(err, http.ErrServerClosed) {
			err = nil
		}
	}
	return errors.Join(err, stop(srv, reqs, grace, drain))
}

// stoppingKey is the key, in the context of a request that serveUntil serves, of a channel closed when the server
// begins to stop.
type stoppingKey struct{}

// serverStopping returns the channel that is closed when the server serving the request of ctx begins to stop: nil,
// which never is, outside serveUntil.
func serverStopping(ctx context.Context) <-chan struct{} {
	c, _ := ctx.Value(stoppingKey{}).(<-chan struct{})
	return c
}

// stop ends srv and waits for the handlers that reqs counts, as serveUntil says.
func stop(srv *http.Server, reqs *inflight, grace, drain time.Duration) error {
	shutdown, cancel := context.WithTimeout(context.Background(), grace)
	defer cancel()
	err := srv.Shutdown(shutdown)
	cutOff := errors.Is(err, context.DeadlineExceeded)
	if err != nil {
		_ = srv.Close() // closes every connection, so the handlers still running see their contexts end
	}
	if left := reqs.end(drain); left > 0 {
		return fmt.Errorf("%d request(s) still running %s after the server was told to stop: the database may be closed under them", left, grace+drain)
	}
	if cutOff {
		return fmt.Errorf("requests still running %s after the server was told to stop were cut off", grace)
	}
	return err
}

// inflight counts the handlers that run, so that a stop can wait for them.
type inflight struct {
	mu    sync.Mutex
	n     int
	ended bool
	idle  chan struct{} // closed when n comes to 0 after end
}

// track runs next for a request, and counts it while it runs. Once end has been called, it refuses the request.
func (f *inflight) track(next http.Handler) http.Handler {
	refuse := secure(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Connection", "close")
		writeError(w, http.StatusServiceUnavailable, "the server is stopping")
	}))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !f.enter() {
			refuse.ServeHTTP(w, r)
			return
		}
		defer f.leave()
		next.ServeHTTP(w, r)
	})
}

func (f *inflight) enter() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.ended {
		return false
	}
	f.n++
	return true
}

func (f *inflight) leave() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.n--
	if f.n == 0 && f.idle != nil {
		close(f.idle)
		f.idle = nil
	}
}

// end refuses the requests that come from now on, waits up to d for the handlers that run to return, and says how many
// still run.
func (f *inflight) end(d time.Duration) int {
	f.mu.Lock()
	f.ended = true
	if f.n == 0 {
		f.mu.Unlock()
		return 0
	}
	if f.idle == nil {
		f.idle = make(chan struct{})
	}
	idle := f.idle
	f.mu.Unlock()
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-idle:
		return 0
	case <-t.C:
		f.mu.Lock()
		defer f.mu.Unlock()
		return f.n
	}
}

func loadOrCreateCertificate(lc ListenConfig) (tls.Certificate, error) {
	if lc.CertFile != "" || lc.KeyFile != "" { // both: see Validate
		return tls.LoadX509KeyPair(lc.CertFile, lc.KeyFile)
	}
	crt, key := lc.GeneratedDir+"/tls.crt", lc.GeneratedDir+"/tls.key"
	if cert, err := tls.LoadX509KeyPair(crt, key); err == nil {
		return cert, nil
	}
	return generateCertificate(lc.Addr, crt, key)
}

// generateCertificate makes a self-signed certificate for the listen address, valid for a year.
func generateCertificate(addr, crtPath, keyPath string) (tls.Certificate, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 100))
	if err != nil {
		return tls.Certificate{}, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "vmsctl server"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{"localhost"},
		IPAddresses:           []net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback},
	}
	if host, _, err := net.SplitHostPort(addr); err == nil && host != "" {
		if ip := net.ParseIP(host); ip != nil {
			if !ip.IsUnspecified() {
				tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
			}
		} else {
			tmpl.DNSNames = append(tmpl.DNSNames, host)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return tls.Certificate{}, err
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return tls.Certificate{}, err
	}
	crtPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil { //nolint:forbidigo // the server writes its own certificate, not the scanned host
		return tls.Certificate{}, fmt.Errorf("writing the certificate key: %w", err)
	}
	if err := os.WriteFile(crtPath, crtPEM, 0o644); err != nil { //nolint:forbidigo,gosec // the server writes its own public certificate
		return tls.Certificate{}, fmt.Errorf("writing the certificate: %w", err)
	}
	return tls.X509KeyPair(crtPEM, keyPEM)
}
