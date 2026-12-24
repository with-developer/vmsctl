package server

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

func readLeaf(t *testing.T, path string) *x509.Certificate {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(data)
	if block == nil {
		t.Fatalf("%s is not PEM", path)
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

// The certificate the server makes for itself: its key is private to the owner, it is for serving and nothing else, it
// lasts a year, and it names the address the server listens on (a wildcard address names nobody).
func TestGeneratedCertificate(t *testing.T) {
	dir := t.TempDir()
	crt, key := filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key")
	if _, err := generateCertificate("vms.example.org:8443", crt, key); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		if fi, err := os.Stat(key); err != nil || fi.Mode().Perm() != 0o600 {
			t.Errorf("the private key is %v, want 0600 (%v)", fi.Mode().Perm(), err)
		}
	}
	c := readLeaf(t, crt)
	if pub, ok := c.PublicKey.(*ecdsa.PublicKey); !ok || pub.Curve != elliptic.P256() {
		t.Errorf("public key %T", c.PublicKey)
	}
	if c.IsCA || c.KeyUsage&x509.KeyUsageCertSign != 0 || len(c.ExtKeyUsage) != 1 || c.ExtKeyUsage[0] != x509.ExtKeyUsageServerAuth {
		t.Errorf("the certificate is for more than serving: CA %v, key usage %v, extended %v", c.IsCA, c.KeyUsage, c.ExtKeyUsage)
	}
	if d := time.Until(c.NotAfter); d < 360*24*time.Hour || d > 366*24*time.Hour {
		t.Errorf("valid for %v", d)
	}
	if c.NotBefore.After(time.Now()) {
		t.Errorf("not valid yet: %v", c.NotBefore)
	}
	names := strings.Join(c.DNSNames, ",")
	if !strings.Contains(names, "localhost") || !strings.Contains(names, "vms.example.org") {
		t.Errorf("DNS names = %v", c.DNSNames)
	}
	has := func(ip string) bool {
		for _, a := range c.IPAddresses {
			if a.Equal(net.ParseIP(ip)) {
				return true
			}
		}
		return false
	}
	if !has("127.0.0.1") || !has("::1") {
		t.Errorf("IP addresses = %v", c.IPAddresses)
	}
	c2 := func(addr string) *x509.Certificate {
		dir := t.TempDir()
		if _, err := generateCertificate(addr, filepath.Join(dir, "c"), filepath.Join(dir, "k")); err != nil {
			t.Fatal(err)
		}
		return readLeaf(t, filepath.Join(dir, "c"))
	}
	for _, a := range c2("0.0.0.0:8443").IPAddresses {
		if a.IsUnspecified() {
			t.Errorf("the certificate names the wildcard address %v", a)
		}
	}
	if got := c2("192.0.2.7:8443"); len(got.IPAddresses) != 3 || !got.IPAddresses[2].Equal(net.ParseIP("192.0.2.7")) {
		t.Errorf("IP addresses = %v", got.IPAddresses)
	}
}

// The certificate is made once and reused (a pin printed at the first start still holds at the next), and given certificate files
// come as a pair.
func TestCertificateIsReusedAndFilesComeInAPair(t *testing.T) {
	dir := t.TempDir()
	lc := ListenConfig{Addr: "127.0.0.1:8443", GeneratedDir: dir}
	first, err := loadOrCreateCertificate(lc)
	if err != nil {
		t.Fatal(err)
	}
	second, err := loadOrCreateCertificate(lc)
	if err != nil {
		t.Fatal(err)
	}
	a, _ := x509.ParseCertificate(first.Certificate[0])
	b, _ := x509.ParseCertificate(second.Certificate[0])
	if SPKIPin(a) != SPKIPin(b) {
		t.Error("the certificate changed between two starts: the pin of the first would stop working")
	}
	for _, lc := range []ListenConfig{{CertFile: "a.crt"}, {KeyFile: "a.key"}} {
		if _, err := loadOrCreateCertificate(lc); err == nil || !strings.Contains(err.Error(), "go together") {
			t.Errorf("%+v: %v", lc, err)
		}
	}
}

// The server speaks TLS 1.2 or later with the certificate whose pin it prints, and stops when it is told to.
func TestServeOverTLSWithThePinItPrints(t *testing.T) {
	srv, _ := newTestServer(t)
	ctx, cancel := context.WithCancel(context.Background())
	type ready struct{ addr, pin string }
	readyc := make(chan ready, 1)
	done := make(chan error, 1)
	go func() {
		done <- srv.Serve(ctx, ListenConfig{Addr: "127.0.0.1:0", GeneratedDir: t.TempDir()}, func(addr, pin string) { readyc <- ready{addr, pin} })
	}()
	var r ready
	select {
	case r = <-readyc:
	case err := <-done:
		t.Fatalf("Serve ended: %v", err)
	case <-time.After(10 * time.Second):
		t.Fatal("the server did not start")
	}
	if !strings.HasPrefix(r.pin, "sha256/") {
		t.Fatalf("pin = %q", r.pin)
	}
	conn, err := tls.Dial("tcp", r.addr, &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12})
	if err != nil {
		t.Fatal(err)
	}
	if got := SPKIPin(conn.ConnectionState().PeerCertificates[0]); got != r.pin {
		t.Errorf("the certificate served has pin %s, the server printed %s", got, r.pin)
	}
	_ = conn.Close()
	if old, err := tls.Dial("tcp", r.addr, &tls.Config{InsecureSkipVerify: true, MaxVersion: tls.VersionTLS11}); err == nil {
		_ = old.Close()
		t.Error("a TLS 1.1 connection was accepted")
	}
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}, Timeout: 5 * time.Second}
	resp, err := client.Get("https://" + r.addr + "/api/v1/overview")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("a request without a token: %d", resp.StatusCode)
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("Serve ended with %v", err)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("the server did not stop")
	}
}

func TestIsLoopback(t *testing.T) {
	for addr, want := range map[string]bool{"127.0.0.1:8443": true, "[::1]:8443": true, "localhost:8443": true, "127.5.6.7:1": true,
		"0.0.0.0:8443": false, ":8443": false, "192.0.2.1:8443": false, "example.org:443": false, "nonsense": false} {
		if got := isLoopback(addr); got != want {
			t.Errorf("isLoopback(%q) = %v", addr, got)
		}
	}
}

// An upload still running when a stop gives up waiting for it must not meet a closed database: Serve returns, and "server
// run" closes the store, only once its handler has returned. The upload is held in the middle of its body (the server has
// said 100 Continue, so the handler is reading it) when the server is told to stop, and its body is finished only after
// Serve has returned and the store is closed, as "server run" does.
func TestServeDoesNotReturnUnderARunningUpload(t *testing.T) {
	store, err := OpenStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	var logs syncBuffer
	srv := New(Config{Store: store, Now: func() time.Time { return testNow }, Logger: slog.New(slog.NewTextHandler(&logs, nil))})
	tok := token(t, store, ScopeIngest, "")

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addrc := make(chan string, 1)
	done := make(chan error, 1)
	go func() {
		// The stop gives up at once: the upload cannot end before its body comes.
		done <- srv.Serve(ctx, ListenConfig{Addr: "127.0.0.1:0", PlainHTTP: true, testGrace: time.Nanosecond}, func(addr, _ string) { addrc <- addr })
	}()
	var addr string
	select {
	case addr = <-addrc:
	case err := <-done:
		t.Fatalf("Serve ended: %v", err)
	}
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second)) // a guard against a hang, not a part of the test
	body := "not a result"
	if _, err := fmt.Fprintf(conn, "POST /api/v1/results HTTP/1.1\r\nHost: vmsctl\r\nAuthorization: Bearer %s\r\nContent-Type: application/json\r\n"+
		"Content-Length: %d\r\nExpect: 100-continue\r\n\r\n", tok, len(body)); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(conn)
	if line, err := br.ReadString('\n'); err != nil || !strings.Contains(line, "100 Continue") {
		t.Fatalf("the server did not ask for the body: %q, %v", line, err)
	}
	if _, err := br.ReadString('\n'); err != nil { // the blank line after 100 Continue
		t.Fatal(err)
	}

	cancel()
	select {
	case err = <-done:
	case <-time.After(30 * time.Second):
		t.Fatal("Serve did not return")
	}
	if err == nil {
		t.Error("Serve returned no error, though it cut off an upload")
	}
	if err := store.Close(); err != nil { // what "server run" does once Serve has returned
		t.Fatal(err)
	}
	_, _ = io.WriteString(conn, body) // the connection is closed once the fix is in: then neither of these does anything
	_, _ = io.ReadAll(br)
	if strings.Contains(logs.String(), "database is closed") {
		t.Errorf("the upload met a closed database after Serve returned:\n%s", logs.String())
	}
}

// syncBuffer is a bytes.Buffer that handlers may write to while the test reads it.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// startRequest sends a GET to addr on a connection of its own, and returns once handler has said on entered that it runs.
func startRequest(t *testing.T, addr string, entered <-chan struct{}) {
	t.Helper()
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	if _, err := io.WriteString(conn, "GET /slow HTTP/1.1\r\nHost: vmsctl\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	select {
	case <-entered:
	case <-time.After(30 * time.Second):
		t.Fatal("the handler did not start")
	}
}

// brokenListener fails every Accept once broken is closed, as a listener whose socket fails does.
type brokenListener struct {
	net.Listener
	broken chan struct{}
}

var errBrokenListener = errors.New("the listener broke")

func (l *brokenListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	select {
	case <-l.broken:
		if c != nil {
			_ = c.Close()
		}
		return nil, errBrokenListener
	default:
		return c, err
	}
}

// Serve returns only once the handlers of the requests it cut off have returned, whether it was told to stop or serving
// failed with an error of its own. The handler is held after its context has ended (its connection was closed by the
// stop), and Serve must not return before it is let go.
func TestServeWaitsForTheHandlersItCutOff(t *testing.T) {
	for _, tc := range []struct {
		name    string
		failure bool // serving fails, rather than the context ending
	}{{"told to stop", false}, {"serving fails", true}} {
		t.Run(tc.name, func(t *testing.T) {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			bl := &brokenListener{Listener: ln, broken: make(chan struct{})}
			entered, canceled, proceed, ended := make(chan struct{}), make(chan struct{}), make(chan struct{}), make(chan struct{})
			h := http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
				close(entered)
				<-r.Context().Done()
				close(canceled)
				<-proceed // still at work, as a handler rolling back its transaction is
				close(ended)
			})
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			done := make(chan error, 1)
			go func() {
				done <- serveUntil(ctx, &http.Server{ReadHeaderTimeout: 10 * time.Second}, h, bl, false, time.Nanosecond, 30*time.Second)
			}()
			startRequest(t, ln.Addr().String(), entered)
			if tc.failure {
				close(bl.broken)
				if c, err := net.Dial("tcp", ln.Addr().String()); err == nil { // the next Accept fails
					_ = c.Close()
				}
			} else {
				cancel()
			}
			<-canceled
			// Only a wrong serveUntil returns here; the wait gives it the time to, and a right one never fails on it.
			select {
			case err := <-done:
				close(proceed)
				t.Fatalf("serveUntil returned (%v) while a handler still ran", err)
			case <-time.After(50 * time.Millisecond):
			}
			close(proceed)
			select {
			case err = <-done:
			case <-time.After(30 * time.Second):
				t.Fatal("serveUntil did not return")
			}
			select {
			case <-ended:
			default:
				t.Error("serveUntil returned while a handler still ran")
			}
			if tc.failure && !errors.Is(err, errBrokenListener) {
				t.Errorf("serveUntil returned %v, want the error of the listener", err)
			}
			if !tc.failure && (err == nil || !strings.Contains(err.Error(), "cut off")) {
				t.Errorf("serveUntil returned %v, want it to say that it cut off requests", err)
			}
		})
	}
}

// A handler that never returns does not hold the stop forever: it gives up after its two waits, and says how many
// requests still run.
func TestServeGivesUpOnAHandlerThatNeverReturns(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	entered, release, ended := make(chan struct{}), make(chan struct{}), make(chan struct{})
	h := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		close(entered)
		<-release // not the context: this handler does not stop when its request is cut off
		close(ended)
	})
	defer func() {
		close(release)
		<-ended
	}()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- serveUntil(ctx, &http.Server{ReadHeaderTimeout: 10 * time.Second}, h, ln, false, time.Nanosecond, time.Millisecond)
	}()
	startRequest(t, ln.Addr().String(), entered)
	cancel()
	select {
	case err = <-done:
	case <-time.After(30 * time.Second):
		t.Fatal("serveUntil did not give up on the handler")
	}
	if err == nil || !strings.Contains(err.Error(), "1 request(s) still running") {
		t.Errorf("serveUntil returned %v, want it to say that a request still runs", err)
	}
}

// Once a stop has waited for the handlers, a request that comes after it is refused without reaching the handler.
func TestInflightRefusesRequestsAfterTheStop(t *testing.T) {
	var f inflight
	reached := false
	h := f.track(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached = true }))
	if left := f.end(time.Second); left != 0 {
		t.Fatalf("end with no handler running: %d left", left)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/overview", nil))
	if reached || rec.Code != http.StatusServiceUnavailable {
		t.Errorf("a request after the stop: reached the handler %v, status %d", reached, rec.Code)
	}
	if rec.Header().Get("X-Content-Type-Options") != "nosniff" || rec.Header().Get("Cache-Control") != "no-store" {
		t.Errorf("the refusal lacks the headers every response carries: %v", rec.Header())
	}
}

// An agent's long poll does not hold a stop for the whole grace: the stop ends it at once with 204, as a poll that found
// no job, and the agent polls again (the server is gone by then, or back). Serve then returns without an error, so that
// "server run" exits 0 when only agents are connected. The poll would otherwise be held for a minute.
func TestServeEndsTheAgentsPollAtOnce(t *testing.T) {
	f := newAgentFixture(t)
	f.srv.cfg.PollHold = time.Minute
	f.clock = time.Now() // the poll's write deadline is set from the clock: a fixed one in the past fails the answer
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addrc := make(chan string, 1)
	done := make(chan error, 1)
	const grace = 5 * time.Second // only a server that waits for the poll to end by itself comes to it
	go func() {
		done <- f.srv.Serve(ctx, ListenConfig{Addr: "127.0.0.1:0", PlainHTTP: true, testGrace: grace}, func(addr, _ string) { addrc <- addr })
	}()
	var addr string
	select {
	case addr = <-addrc:
	case err := <-done:
		t.Fatalf("Serve ended: %v", err)
	}
	type answer struct {
		code int
		err  error
	}
	polled := make(chan answer, 1)
	reqCtx, endPoll := context.WithCancel(context.Background())
	defer endPoll() // a poll still held when the test fails ends with it
	go func() {
		req, _ := http.NewRequestWithContext(reqCtx, http.MethodPost, "http://"+addr+"/api/v1/agent/poll", strings.NewReader(`{"allow":["kisa-2026"]}`))
		req.Header.Set("Authorization", "Bearer "+f.agent)
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			polled <- answer{err: err}
			return
		}
		_ = resp.Body.Close()
		polled <- answer{code: resp.StatusCode}
	}()
	// The poll waits for a job once it has asked for the host's wake-up: stop only then.
	for waiting := false; !waiting; {
		f.srv.jobs.mu.Lock()
		_, waiting = f.srv.jobs.ch[f.host]
		f.srv.jobs.mu.Unlock()
		select {
		case a := <-polled:
			t.Fatalf("the poll ended before the stop: %d, %v", a.code, a.err)
		case <-time.After(time.Millisecond):
		}
	}
	start := time.Now()
	cancel()
	select {
	case a := <-polled:
		if a.err != nil || a.code != http.StatusNoContent {
			t.Errorf("the poll held at the stop ended with %d, %v; want 204", a.code, a.err)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("the poll did not end")
	}
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("Serve returned %v after %s, want no error", err, time.Since(start).Round(time.Millisecond))
		}
	case <-time.After(30 * time.Second):
		t.Fatal("Serve did not return")
	}
}

// panicAssets is a dashboard whose files make the handler panic.
type panicAssets struct{ said any }

func (a panicAssets) Open(string) (fs.File, error) { panic(a.said) }

// What a handler's panic says can hold a token or a value of a host: neither the log of the server nor that of net/http has it, and
// the log says where it was. The connection is cut, as net/http does, and the server goes on.
func TestPanicOfAHandlerIsLoggedWithoutWhatItSaid(t *testing.T) {
	const secret = "s3cret-in-a-panic"
	for kind, said := range map[string]any{"string": secret, "error": errors.New(secret), "value": struct{ Token string }{secret}} {
		t.Run(kind, func(t *testing.T) {
			_, store := newTestServer(t)
			var logs, netLogs bytes.Buffer
			srv := New(Config{Store: store, Web: panicAssets{said}, Logger: slog.New(slog.NewTextHandler(&logs, nil))})
			ts := httptest.NewUnstartedServer(srv.Handler())
			ts.Config.ErrorLog = log.New(&netLogs, "", 0)
			ts.Start()
			defer ts.Close()
			if resp, err := ts.Client().Get(ts.URL + "/hosts/" + secret); err == nil {
				_ = resp.Body.Close()
				t.Errorf("status %d, want the connection cut", resp.StatusCode)
			}
			resp, err := ts.Client().Get(ts.URL + "/healthz")
			if err != nil || resp.StatusCode != http.StatusOK {
				t.Fatalf("the server does not go on: %v %v", resp, err)
			}
			_ = resp.Body.Close()
			ts.Close() // waits for the handlers, so that the logs are complete
			if all := logs.String() + netLogs.String(); strings.Contains(all, secret) {
				t.Errorf("the log has what the panic said: %s", all)
			}
			for _, want := range []string{"level=ERROR", "this is a bug of vmsctl, please report it", `route="GET /{path...}"`, "server.panicAssets.Open serve_test.go:"} {
				if !strings.Contains(logs.String(), want) {
					t.Errorf("the log does not have %q: %s", want, logs.String())
				}
			}
		})
	}
}
