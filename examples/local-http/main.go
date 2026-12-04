// Command local-http is a minimal "OpenCode pair --remote"-like example: it
// starts a local HTTP service and exposes it through OpenTunnel relay mode.
//
// OpenCode's pair command is a relay (not a P2P peer session): the local server
// is published on https://<route>.<tunnel-hostname>, and the CLI prints
// one-time /auth/connect/<code> links for a browser or app. This example
// mirrors that shape with pkg/client: random route by default, a one-time
// pairing code, a short expiry, and a cookie-backed paired session.
package main

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/ByteHammerLabs/selvage-tunnel/pkg/client"
	"github.com/ByteHammerLabs/selvage-tunnel/pkg/protocol"
)

const (
	// pairingTTL is how long the one-time link stays valid, matching the
	// "Links work once and expire in N minutes" behavior of OpenCode pair.
	pairingTTL = 5 * time.Minute
)

func main() {
	brand, err := protocol.LoadBrand(os.LookupEnv)
	if err != nil {
		log.Fatalf("brand config: %v", err)
	}
	apiDefault := brand.DefaultAPI
	if value, ok := os.LookupEnv(brand.Env("API")); ok && value != "" {
		apiDefault = value
	}

	var (
		apiURL  = flag.String("api", apiDefault, "selvage-tunnel API base URL")
		profile = flag.String("profile", "opencode", "local profile name for the tunnel identity")
		listen  = flag.String("listen", "127.0.0.1:0", "local HTTP listen address")
		route   = flag.String("route", "", "public route: empty for a random label, @ for the tunnel hostname, or one DNS label")
	)
	flag.Parse()

	if !protocol.IsValidProfile(*profile) {
		log.Fatalf("invalid -profile %q: use lowercase letters, numbers, and hyphens", *profile)
	}
	if *route != "" && !protocol.IsValidRoute(*route) {
		log.Fatalf("invalid -route %q: use empty, @, or one DNS label", *route)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	listener, err := net.Listen("tcp", *listen)
	if err != nil {
		log.Fatalf("local listen: %v", err)
	}
	target := listener.Addr().String()
	if host, port, err := net.SplitHostPort(target); err == nil && host == "" {
		target = net.JoinHostPort("127.0.0.1", port)
	}

	// The code is issued only after the tunnel is ready, so a slow certificate
	// issuance cannot consume the pairing window.
	pairing := &pairingState{}
	server := &http.Server{Handler: localHandler(pairing), ReadHeaderTimeout: 5 * time.Second}
	go func() {
		if err := server.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Printf("local HTTP server stopped: %v", err)
			stop()
		}
	}()
	defer func() {
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = server.Shutdown(shutdownCtx)
	}()

	options := client.ClientOptions{Brand: &brand}
	if *apiURL != "" {
		parsed, err := url.Parse(*apiURL)
		if err != nil || parsed.Host == "" || (parsed.Scheme != "http" && parsed.Scheme != "https") {
			log.Fatalf("invalid -api %q", *apiURL)
		}
		options.API = parsed
	}
	c := client.NewClient(options)
	if c.API().Base() == nil {
		log.Fatal("no API configured; pass -api or set " + brand.Env("API"))
	}

	identity, err := ensureTunnel(ctx, c, *profile)
	if err != nil {
		log.Fatalf("ensure tunnel: %v", err)
	}

	publicRoute := *route
	if publicRoute == "" {
		publicRoute, err = randomRoute()
		if err != nil {
			log.Fatalf("random route: %v", err)
		}
	}

	tunnel, err := c.Connect(*profile, client.Routes{publicRoute: protocol.NewRoute(target)})
	if err != nil {
		log.Fatalf("connect tunnel: %v", err)
	}
	defer func() { _ = tunnel.Close() }()

	readyCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	err = tunnel.Ready(readyCtx)
	cancel()
	if err != nil {
		log.Fatalf("tunnel ready: %v", err)
	}
	if err := pairing.issue(pairingTTL); err != nil {
		log.Fatalf("pairing code: %v", err)
	}

	link := pairing.link(publicRoute, identity.Hostname)
	fmt.Printf("local service: http://%s\n", target)
	fmt.Printf("public URL:    %s\n", publicURL(publicRoute, identity.Hostname))
	fmt.Printf("pairing link:  %s\n", link)
	fmt.Printf("Links work once and expire in %d minutes.\n", int(pairingTTL/time.Minute))

	events := tunnel.Subscribe()
	for {
		select {
		case <-ctx.Done():
			return
		case event, ok := <-events:
			if !ok {
				return
			}
			logEvent(event)
		}
	}
}

// ensureTunnel reuses an existing identity or creates and provisions a new one.
func ensureTunnel(ctx context.Context, c *client.Client, profile string) (*client.Identity, error) {
	identity, err := c.Get(profile)
	if err != nil {
		return nil, err
	}
	if identity != nil {
		return c.Ensure(ctx, profile)
	}
	last := client.ProvisionStage("")
	return c.Create(ctx, profile, func(stage client.ProvisionStage) {
		if stage == last {
			return
		}
		last = stage
		log.Printf("provisioning: %s", stage)
	})
}

// pairingState is the local server's one-time pairing code and session cookie.
type pairingState struct {
	mu      sync.Mutex
	code    string
	session string
	expires time.Time
	used    bool
}

func (p *pairingState) issue(ttl time.Duration) error {
	code, err := randomToken(16)
	if err != nil {
		return err
	}
	session, err := randomToken(32)
	if err != nil {
		return err
	}
	p.mu.Lock()
	p.code = code
	p.session = session
	p.expires = time.Now().Add(ttl)
	p.used = false
	p.mu.Unlock()
	return nil
}

func (p *pairingState) consume(code string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.used || p.code == "" || time.Now().After(p.expires) {
		return false
	}
	if subtle.ConstantTimeCompare([]byte(code), []byte(p.code)) != 1 {
		return false
	}
	p.used = true
	return true
}

func (p *pairingState) authorized(r *http.Request) bool {
	cookie, err := r.Cookie("pair_session")
	if err != nil {
		return false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.session != "" && subtle.ConstantTimeCompare([]byte(cookie.Value), []byte(p.session)) == 1
}

func (p *pairingState) link(route, hostname string) string {
	p.mu.Lock()
	code := p.code
	p.mu.Unlock()
	return publicURL(route, hostname) + "/auth/connect/" + code
}

// localHandler is the application being exposed. Replace it with your own
// server (OpenCode's web/API, a dev server, an internal dashboard, ...).
func localHandler(pairing *pairingState) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/health", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "service": "opencode-pair-like"})
	})
	mux.HandleFunc("/auth/connect/", func(w http.ResponseWriter, r *http.Request) {
		code := strings.TrimPrefix(r.URL.Path, "/auth/connect/")
		if strings.Contains(code, "/") || !pairing.consume(code) {
			http.Error(w, "pairing link is invalid, expired, or already used", http.StatusUnauthorized)
			return
		}
		pairing.mu.Lock()
		session := pairing.session
		pairing.mu.Unlock()
		http.SetCookie(w, &http.Cookie{
			Name:     "pair_session",
			Value:    session,
			Path:     "/",
			HttpOnly: true,
			Secure:   true,
			SameSite: http.SameSiteLaxMode,
		})
		http.Redirect(w, r, "/", http.StatusSeeOther)
	})
	mux.HandleFunc("/api/session", func(w http.ResponseWriter, r *http.Request) {
		if !pairing.authorized(r) {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "pairing required"})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"id":      "demo-session",
			"status":  "running",
			"message": "This local service was paired through a one-time selvage-tunnel link.",
		})
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		if !pairing.authorized(r) {
			http.Error(w, "pairing required: open the one-time link printed at startup", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = fmt.Fprint(w, `<!doctype html>
<html lang="en">
<meta charset="utf-8">
<title>OpenCode pair-like local service</title>
<body>
<h1>OpenCode pair-like local service</h1>
<p>This page is served on loopback and exposed through selvage-tunnel relay mode.</p>
<p>You are seeing this because the one-time pairing link set a session cookie.</p>
<ul>
  <li><a href="/health">/health</a></li>
  <li><a href="/api/session">/api/session</a></li>
</ul>
</body>
</html>`)
	})
	return mux
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func publicURL(route, hostname string) string {
	if route == protocol.RootRoute {
		return "https://" + hostname
	}
	return "https://" + route + "." + hostname
}

func randomRoute() (string, error) {
	suffix, err := randomToken(4)
	if err != nil {
		return "", err
	}
	return "pair-" + suffix, nil
}

func randomToken(size int) (string, error) {
	buffer := make([]byte, size)
	if _, err := rand.Read(buffer); err != nil {
		return "", err
	}
	return hex.EncodeToString(buffer), nil
}

func logEvent(event client.Event) {
	switch event.Kind {
	case client.EventConnecting:
		log.Printf("bridge connecting (attempt %d)", event.Attempt)
	case client.EventConnected:
		log.Printf("bridge connected (session %s)", event.Session)
	case client.EventDisconnected:
		log.Printf("bridge disconnected: %s", event.Reason)
	case client.EventReconnecting:
		log.Printf("bridge reconnecting in %dms (attempt %d)", event.DelayMS, event.Attempt)
	case client.EventConnectionOpened:
		log.Printf("visitor conn=%d route=%s peer=%s", event.Conn, event.Route, event.Peer)
	case client.EventConnectionClosed:
		if event.Error != nil {
			log.Printf("visitor conn=%d closed: %s", event.Conn, *event.Error)
			return
		}
		log.Printf("visitor conn=%d closed", event.Conn)
	case client.EventCertificateRenewed:
		log.Printf("certificate renewed (expires %s)", event.Expiry)
	case client.EventStopped:
		if event.Error != nil {
			log.Printf("tunnel stopped: %s", *event.Error)
			return
		}
		log.Print("tunnel stopped")
	}
}
