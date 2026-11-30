package proxy

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/proxy"
)

// TransportManager builds and caches HTTP clients for upstream connections,
// supporting optional HTTP/HTTPS/SOCKS5 upstream proxies.
type TransportManager struct {
	mu            sync.RWMutex
	proxyURL      string
	headerTimeout time.Duration
	transport     *http.Transport
	metaClient    *http.Client // Finite header timeout, no automatic redirects
	streamClient  *http.Client // No overall body timeout (respects request context), no automatic redirects
}

func NewTransportManager(proxyURL string, headerTimeout time.Duration) (*TransportManager, error) {
	tm := &TransportManager{}
	if err := tm.Reconfigure(proxyURL, headerTimeout); err != nil {
		return nil, err
	}
	return tm, nil
}

func (tm *TransportManager) Reconfigure(proxyURL string, headerTimeout time.Duration) error {
	if headerTimeout <= 0 {
		headerTimeout = 60 * time.Second
	}

	tm.mu.RLock()
	if tm.transport != nil && tm.proxyURL == proxyURL && tm.headerTimeout == headerTimeout {
		tm.mu.RUnlock()
		return nil
	}
	tm.mu.RUnlock()

	tr, err := buildTransport(proxyURL, headerTimeout)
	if err != nil {
		return err
	}

	noRedirect := func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}

	metaClient := &http.Client{
		Transport:     tr,
		Timeout:       headerTimeout,
		CheckRedirect: noRedirect,
	}
	streamClient := &http.Client{
		Transport:     tr,
		Timeout:       0, // Streaming downloads rely on request context cancellation instead of a total timeout.
		CheckRedirect: noRedirect,
	}

	tm.mu.Lock()
	old := tm.transport
	tm.proxyURL = proxyURL
	tm.headerTimeout = headerTimeout
	tm.transport = tr
	tm.metaClient = metaClient
	tm.streamClient = streamClient
	tm.mu.Unlock()

	if old != nil {
		old.CloseIdleConnections()
	}
	return nil
}

func (tm *TransportManager) MetaClient() *http.Client {
	tm.mu.RLock()
	defer tm.mu.RUnlock()
	return tm.metaClient
}

func (tm *TransportManager) StreamClient() *http.Client {
	tm.mu.RLock()
	defer tm.mu.RUnlock()
	return tm.streamClient
}

func buildTransport(rawProxy string, headerTimeout time.Duration) (*http.Transport, error) {
	dialer := &net.Dialer{
		Timeout:   15 * time.Second,
		KeepAlive: 30 * time.Second,
	}

	tr := &http.Transport{
		DialContext:           dialer.DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          256,
		MaxIdleConnsPerHost:   64,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   15 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		ResponseHeaderTimeout: headerTimeout,
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
		},
	}

	trimmed := strings.TrimSpace(rawProxy)
	if trimmed == "" {
		tr.Proxy = http.ProxyFromEnvironment
		return tr, nil
	}

	u, err := url.Parse(trimmed)
	if err != nil {
		return nil, fmt.Errorf("parse upstream proxy %q: %w", rawProxy, err)
	}
	switch strings.ToLower(u.Scheme) {
	case "http", "https":
		tr.Proxy = http.ProxyURL(u)
	case "socks5", "socks5h":
		socksDialer, err := proxy.FromURL(u, dialer)
		if err != nil {
			return nil, fmt.Errorf("configure socks5 proxy: %w", err)
		}
		if ctxDialer, ok := socksDialer.(proxy.ContextDialer); ok {
			tr.DialContext = ctxDialer.DialContext
		} else {
			tr.DialContext = func(_ context.Context, network, addr string) (net.Conn, error) {
				return socksDialer.Dial(network, addr)
			}
		}
		tr.Proxy = nil
	default:
		return nil, fmt.Errorf("unsupported upstream proxy scheme %q", u.Scheme)
	}
	return tr, nil
}

var hopByHopHeaders = map[string]struct{}{
	"Connection":          {},
	"Proxy-Connection":    {},
	"Keep-Alive":          {},
	"Proxy-Authenticate":  {},
	"Proxy-Authorization": {},
	"Te":                  {},
	"Trailer":             {},
	"Transfer-Encoding":   {},
	"Upgrade":             {},
}

func copyHeadersFiltered(dst, src http.Header, exclude map[string]struct{}) {
	for k, vals := range src {
		if _, hop := hopByHopHeaders[http.CanonicalHeaderKey(k)]; hop {
			continue
		}
		if exclude != nil {
			if _, skip := exclude[http.CanonicalHeaderKey(k)]; skip {
				continue
			}
		}
		for _, v := range vals {
			dst.Add(k, v)
		}
	}
}

func copyResponseHeaders(dst, src http.Header) {
	copyHeadersFiltered(dst, src, nil)
}

func stripRequestForwardHeaders(dst, src http.Header) {
	exclude := map[string]struct{}{
		"Host":              {},
		"Cf-Connecting-Ip":  {},
		"Cf-Ray":            {},
		"Cf-Ipcountry":      {},
		"Cf-Visitor":        {},
		"X-Forwarded-For":   {},
		"X-Forwarded-Host":  {},
		"X-Forwarded-Proto": {},
		"X-Real-Ip":         {},
	}
	copyHeadersFiltered(dst, src, exclude)
}

// isRedirectStatus reports whether status code is a standard HTTP redirect.
func isRedirectStatus(code int) bool {
	return code == http.StatusMovedPermanently ||
		code == http.StatusFound ||
		code == http.StatusSeeOther ||
		code == http.StatusTemporaryRedirect ||
		code == http.StatusPermanentRedirect
}

// doFollowingRedirects executes a GET or HEAD request and follows redirects server-side,
// stripping Authorization/Cookie on cross-host hops (e.g. S3 / R2 / CDN pre-signed URLs).
func doFollowingRedirects(
	ctx context.Context,
	client *http.Client,
	method string,
	targetURL string,
	headers http.Header,
	maxHops int,
	allowRedirectHost func(*url.URL) bool,
) (*http.Response, error) {
	if maxHops <= 0 {
		maxHops = 8
	}
	curURL := targetURL
	curHeaders := headers.Clone()

	for hop := 0; hop <= maxHops; hop++ {
		parsedCur, err := url.Parse(curURL)
		if err != nil {
			return nil, err
		}
		req, err := http.NewRequestWithContext(ctx, method, curURL, nil)
		if err != nil {
			return nil, err
		}
		req.Header = curHeaders.Clone()

		resp, err := client.Do(req)
		if err != nil {
			return nil, err
		}

		if !isRedirectStatus(resp.StatusCode) {
			return resp, nil
		}

		loc := resp.Header.Get("Location")
		if loc == "" {
			return resp, nil
		}

		nextParsed, err := parsedCur.Parse(loc)
		if err != nil {
			return resp, nil
		}
		if nextParsed.Scheme != "http" && nextParsed.Scheme != "https" {
			return resp, nil
		}
		if allowRedirectHost != nil && !allowRedirectHost(nextParsed) {
			return resp, nil
		}

		_ = resp.Body.Close()

		// Strip sensitive auth headers when crossing origins (S3/R2 reject foreign Bearer tokens).
		if !strings.EqualFold(nextParsed.Host, parsedCur.Host) {
			curHeaders.Del("Authorization")
			curHeaders.Del("Cookie")
		}
		if resp.StatusCode == http.StatusSeeOther && method != http.MethodHead {
			method = http.MethodGet
		}
		curURL = nextParsed.String()
	}

	return nil, errors.New("too many upstream redirects")
}

// requestSchemeHost determines the external scheme and host seen by the client.
func requestSchemeHost(r *http.Request) (string, string) {
	scheme := "https"
	if r.TLS == nil {
		if proto := strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")); proto != "" {
			scheme = strings.ToLower(proto)
		} else if r.Header.Get("CF-Visitor") == "" && (strings.HasPrefix(r.Host, "127.0.0.1") || strings.HasPrefix(r.Host, "localhost")) {
			scheme = "http"
		}
	}
	host := r.Host
	if host == "" {
		host = r.Header.Get("X-Forwarded-Host")
	}
	return scheme, host
}

func streamResponse(w http.ResponseWriter, resp *http.Response, method string) {
	copyResponseHeaders(w.Header(), resp.Header)
	w.WriteHeader(resp.StatusCode)
	if method == http.MethodHead {
		return
	}
	_, _ = io.Copy(w, resp.Body)
}
