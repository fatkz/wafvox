package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode"

	"wafcore/internal/httpx"
	"wafcore/internal/tlsx"
)

type counter struct {
	mu     sync.Mutex
	total  int64
	routes map[string]int64
	last   map[string]any
	media  media
	writes *writeTracker
}

func newCounter() *counter {
	return &counter{routes: map[string]int64{}, writes: newWriteTracker()}
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(value)
}

type product struct {
	ID    string  `json:"id"`
	Name  string  `json:"name"`
	Price float64 `json:"price"`
}

var catalog = []product{
	{"p-7", "C++ book", 175},
	{"p-8", "Python book", 160},
	{"p-9", "Bookmark", 25},
	{"p-12", "O'Neill surf jacket", 2450},
	{"p-15", "Tea glass set", 320},
	{"p-21", "RTX-4090 Ti graphics card", 89999},
	{"p-30", "Istanbul case", 149},
	{"p-31", "a+b math set", 210},
}

const maxRoutes = 512

func (c *counter) hit(method, path string) {
	key := method + " " + path
	c.mu.Lock()
	defer c.mu.Unlock()
	c.total++
	if _, known := c.routes[key]; !known && len(c.routes) >= maxRoutes {
		key = "other"
	}
	c.routes[key]++
}

func (c *counter) snapshot() map[string]any {
	c.mu.Lock()
	defer c.mu.Unlock()
	routes := make(map[string]int64, len(c.routes))
	for key, value := range c.routes {
		routes[key] = value
	}
	return map[string]any{"total": c.total, "routes": routes}
}

func (c *counter) reset() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.total = 0
	c.routes = map[string]int64{}
	c.last = nil
	c.media.reset()
	c.writes.reset()
}

func clientName(r *http.Request) string {
	if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
		return r.TLS.PeerCertificates[0].Subject.CommonName
	}
	return ""
}

func (c *counter) attach(body []byte) {
	sum := sha256.Sum256(body)
	c.mu.Lock()
	if c.last != nil {
		c.last["body_length"] = len(body)
		c.last["body_sha256"] = hex.EncodeToString(sum[:])
	}
	c.mu.Unlock()
}

func (c *counter) remember(r *http.Request) {
	seen := map[string]any{
		"method":      r.Method,
		"path":        r.URL.Path,
		"raw_query":   r.URL.RawQuery,
		"host":        r.Host,
		"proto":       r.Proto,
		"headers":     r.Header.Clone(),
		"client_name": clientName(r),
	}
	c.mu.Lock()
	c.last = seen
	c.mu.Unlock()
}

func (c *counter) lastSeen() map[string]any {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.last
}

func fold(text string) (string, string) {
	return strings.ToLower(text), strings.ToLowerSpecial(unicode.TurkishCase, text)
}

func search(w http.ResponseWriter, r *http.Request) {
	values := r.URL.Query()
	query := values.Get("q")
	page, err := strconv.Atoi(values.Get("page"))
	if err != nil || page < 1 {
		page = 1
	}
	plain, turkish := fold(strings.TrimSpace(query))
	items := []product{}
	for _, item := range catalog {
		namePlain, nameTurkish := fold(item.Name)
		if plain != "" && (strings.Contains(namePlain, plain) || strings.Contains(nameTurkish, turkish)) {
			items = append(items, item)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"query": query, "page": page, "items": items})
}

func productByID(w http.ResponseWriter, r *http.Request) {
	for _, item := range catalog {
		if item.ID == r.PathValue("id") {
			writeJSON(w, http.StatusOK, item)
			return
		}
	}
	writeJSON(w, http.StatusNotFound, map[string]string{"error": "not_found"})
}

func (c *counter) read(w http.ResponseWriter, r *http.Request) ([]byte, bool) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxEchoBody))
	if err != nil {
		writeJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"error": "body_too_large"})
		return nil, false
	}
	c.attach(body)
	return body, true
}

func (c *counter) orders(w http.ResponseWriter, r *http.Request) {
	body, ok := c.read(w, r)
	if !ok {
		return
	}
	var order struct {
		SKU      string `json:"sku"`
		Quantity int    `json:"quantity"`
		Note     string `json:"note"`
	}
	json.Unmarshal(body, &order)
	sum := sha256.Sum256(body)
	writeJSON(w, http.StatusCreated, map[string]any{"order_id": "o-" + hex.EncodeToString(sum[:4]), "sku": order.SKU, "quantity": order.Quantity, "note": order.Note})
}

func (c *counter) contact(w http.ResponseWriter, r *http.Request) {
	body, ok := c.read(w, r)
	if !ok {
		return
	}
	received := [][2]string{}
	for _, segment := range strings.Split(string(body), "&") {
		if segment == "" {
			continue
		}
		rawName, rawValue, _ := strings.Cut(segment, "=")
		name, errName := url.QueryUnescape(rawName)
		value, errValue := url.QueryUnescape(rawValue)
		if errName != nil || errValue != nil {
			continue
		}
		received = append(received, [2]string{name, value})
	}
	writeJSON(w, http.StatusOK, map[string]any{"received": received})
}

func (c *counter) feedback(w http.ResponseWriter, r *http.Request) {
	if _, ok := c.read(w, r); !ok {
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]bool{"received": true})
}

func redirect(w http.ResponseWriter, r *http.Request) {
	location := "/search?q=new"
	if r.URL.Query().Get("kind") == "internal" {
		location = "https://shop:8443/search?q=new"
	}
	w.Header().Set("Location", location)
	w.WriteHeader(http.StatusFound)
}

func catalogFile(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Cache-Control", "public, max-age=300")
	w.Header().Set("Vary", "Accept-Encoding")
	writeJSON(w, http.StatusOK, map[string]any{"items": catalog})
}

func cookies(w http.ResponseWriter, r *http.Request) {
	w.Header().Add("Set-Cookie", "cart=3; Path=/; Secure; HttpOnly; SameSite=Lax")
	w.Header().Add("Set-Cookie", "preference=list; Path=/; Secure; Max-Age=3600")
	w.Header().Set("Cache-Control", "private, no-store")
	writeJSON(w, http.StatusOK, map[string]any{"cookie": r.Header.Get("Cookie")})
}

func (c *counter) echo(w http.ResponseWriter, r *http.Request) {
	body, ok := c.read(w, r)
	if !ok {
		return
	}
	sum := sha256.Sum256(body)
	client := clientName(r)
	writeJSON(w, http.StatusOK, map[string]any{
		"method":       r.Method,
		"path":         r.URL.Path,
		"raw_query":    r.URL.RawQuery,
		"host":         r.Host,
		"content_type": r.Header.Get("Content-Type"),
		"body_length":  len(body),
		"body_sha256":  hex.EncodeToString(sum[:]),
		"headers":      r.Header,
		"client_name":  client,
	})
}

func application(hits *counter) http.Handler {
	routes := http.NewServeMux()
	routes.HandleFunc("GET /search", search)
	routes.HandleFunc("POST /echo", hits.echo)
	routes.HandleFunc("POST /orders", hits.orders)
	routes.HandleFunc("POST /contact", hits.contact)
	routes.HandleFunc("POST /feedback", hits.feedback)
	routes.HandleFunc("GET /redirect", redirect)
	routes.HandleFunc("GET /catalog.json", catalogFile)
	routes.HandleFunc("GET /cookies", cookies)
	routes.HandleFunc("GET /products/{id}", productByID)
	routes.HandleFunc("POST /images", hits.media.images)
	routes.HandleFunc("GET /account", hits.media.account)
	routes.HandleFunc("POST /writes", hits.writes.handle)
	routes.HandleFunc("GET /limited", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})
	realtime(routes)
	routes.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "not_found"})
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Path == "/healthz" {
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			io.WriteString(w, "ok\n")
			return
		}
		hits.hit(r.Method, r.URL.Path)
		hits.remember(r)
		routes.ServeHTTP(w, r)
	})
}

func hooks(hits *counter) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /__test/counter", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, hits.snapshot())
	})
	mux.HandleFunc("GET /__test/last", func(w http.ResponseWriter, _ *http.Request) {
		seen := hits.lastSeen()
		if seen == nil {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "no_request"})
			return
		}
		writeJSON(w, http.StatusOK, seen)
	})
	mux.HandleFunc("GET /__test/uploads", hits.media.list)
	mux.HandleFunc("GET /__test/uploads/last", hits.media.latest)
	mux.HandleFunc("POST /__test/account", hits.media.configure)
	mux.HandleFunc("GET /__test/writes", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, hits.writes.snapshot())
	})
	mux.HandleFunc("POST /__test/reset", func(w http.ResponseWriter, _ *http.Request) {
		hits.reset()
		w.WriteHeader(http.StatusNoContent)
	})
	return mux
}

func env(key, fallback string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return fallback
}

func server(addr string, handler http.Handler) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       60 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}
}

func serve(ctx context.Context, out io.Writer) error {
	dir := env("SECRETS_DIR", "/run/secrets/waf")
	hits := newCounter()
	clients := strings.Split(env("SHOP_ALLOWED_CLIENTS", "agent"), ",")
	appTLS, err := tlsx.MutualServer(dir, clients)
	if err != nil {
		return err
	}
	app := server(env("SHOP_LISTEN", ":8443"), application(hits))
	app.TLSConfig = appTLS
	health := httpx.HealthServer(env("HEALTH_LISTEN", "127.0.0.1:8081"), nil)
	servers := []*http.Server{app, health}
	failed := make(chan error, 3)
	go func() { failed <- health.ListenAndServe() }()
	go func() { failed <- app.ListenAndServeTLS("", "") }()
	if os.Getenv("SHOP_TEST_HOOKS") == "1" {
		hookTLS, err := tlsx.MutualServer(dir, strings.Split(env("SHOP_HOOK_CLIENTS", "tester"), ","))
		if err != nil {
			return err
		}
		hook := server(env("SHOP_HOOKS_LISTEN", ":9443"), hooks(hits))
		hook.TLSConfig = hookTLS
		servers = append(servers, hook)
		go func() { failed <- hook.ListenAndServeTLS("", "") }()
	}
	fmt.Fprintln(out, "sample shop listening", app.Addr)
	select {
	case err := <-failed:
		return err
	case <-ctx.Done():
	}
	stop, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for _, item := range servers {
		item.Shutdown(stop)
	}
	return nil
}

func run(args []string, out io.Writer) int {
	if len(args) != 1 {
		fmt.Fprintln(out, "usage: shop serve|healthcheck")
		return 2
	}
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()
	var err error
	switch args[0] {
	case "serve":
		err = serve(ctx, out)
	case "healthcheck":
		err = httpx.Probe(env("HEALTH_LISTEN", "127.0.0.1:8081"), "/healthz")
	default:
		fmt.Fprintln(out, "usage: shop serve|healthcheck")
		return 2
	}
	if err != nil && !errors.Is(err, http.ErrServerClosed) {
		fmt.Fprintln(out, "error:", err)
		return 1
	}
	return 0
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout))
}

const maxEchoBody = 8 << 20
