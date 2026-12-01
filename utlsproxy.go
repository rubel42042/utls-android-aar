package utlsproxy

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	utls "github.com/refraction-networking/utls"
	_ "golang.org/x/crypto/x509roots/fallback"
	"golang.org/x/net/http2"
	"golang.org/x/net/proxy"
)

var (
	mu           sync.RWMutex
	listener     net.Listener
	server       *http.Server
	activeProf   = "chrome"
	upstreamSpec = ""
	caCert       *x509.Certificate
	caKey        *ecdsa.PrivateKey
	leafCache    = map[string]*tls.Certificate{}

	rootOnce sync.Once
	rootPool *x509.CertPool

	poolMu sync.Mutex
	h2Pool = map[string]*http2.ClientConn{}
)

var hopHeaders = []string{
	"Connection",
	"Proxy-Connection",
	"Keep-Alive",
	"Proxy-Authenticate",
	"Proxy-Authorization",
	"Te",
	"Trailer",
	"Transfer-Encoding",
	"Upgrade",
}

func getRootCAs() *x509.CertPool {
	rootOnce.Do(func() {
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		dirs := []string{
			"/apex/com.android.conscrypt/cacerts",
			"/system/etc/security/cacerts",
			"/data/misc/user/0/cacerts-added",
		}
		for _, dir := range dirs {
			entries, err := os.ReadDir(dir)
			if err != nil {
				continue
			}
			for _, entry := range entries {
				if entry.IsDir() {
					continue
				}
				data, err := os.ReadFile(filepath.Join(dir, entry.Name()))
				if err != nil {
					continue
				}
				if !pool.AppendCertsFromPEM(data) {
					if cert, err := x509.ParseCertificate(data); err == nil {
						pool.AddCert(cert)
					}
				}
			}
		}
		rootPool = pool
	})
	return rootPool
}

func clearH2Pool() {
	poolMu.Lock()
	for k, cc := range h2Pool {
		if cc != nil {
			_ = cc.Close()
		}
		delete(h2Pool, k)
	}
	poolMu.Unlock()
}

func GenerateCA() (string, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", err
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "Blast Local TLS CA", Organization: []string{"Blast"}},
		NotBefore:             time.Now().Add(-24 * time.Hour),
		NotAfter:              time.Now().Add(3650 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return "", err
	}
	keyBytes, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return "", err
	}
	certPem := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPem := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyBytes})
	return string(certPem) + "|||" + string(keyPem), nil
}

func Start(profile, upstreamProxy, caCertPEM, caKeyPEM string) (int, error) {
	Stop()
	if err := loadCA(caCertPEM, caKeyPEM); err != nil {
		return 0, err
	}
	mu.Lock()
	activeProf = strings.ToLower(strings.TrimSpace(profile))
	upstreamSpec = strings.TrimSpace(upstreamProxy)
	leafCache = map[string]*tls.Certificate{}
	mu.Unlock()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	srv := &http.Server{Handler: http.HandlerFunc(handleHTTP)}
	mu.Lock()
	listener = ln
	server = srv
	mu.Unlock()
	go func() { _ = srv.Serve(ln) }()
	return ln.Addr().(*net.TCPAddr).Port, nil
}

func Stop() {
	mu.Lock()
	ln := listener
	srv := server
	listener = nil
	server = nil
	mu.Unlock()
	clearH2Pool()
	if srv != nil {
		_ = srv.Close()
	}
	if ln != nil {
		_ = ln.Close()
	}
}

func SetProfile(profile string) {
	mu.Lock()
	next := strings.ToLower(strings.TrimSpace(profile))
	changed := next != activeProf
	activeProf = next
	mu.Unlock()
	if changed {
		clearH2Pool()
	}
}

func SetUpstream(upstreamProxy string) {
	mu.Lock()
	next := strings.TrimSpace(upstreamProxy)
	changed := next != upstreamSpec
	upstreamSpec = next
	mu.Unlock()
	if changed {
		clearH2Pool()
	}
}

func loadCA(certPEM, keyPEM string) error {
	cb, _ := pem.Decode([]byte(certPEM))
	kb, _ := pem.Decode([]byte(keyPEM))
	if cb == nil || kb == nil {
		return fmt.Errorf("invalid CA PEM")
	}
	cert, err := x509.ParseCertificate(cb.Bytes)
	if err != nil {
		return err
	}
	key, err := x509.ParseECPrivateKey(kb.Bytes)
	if err != nil {
		return err
	}
	mu.Lock()
	caCert = cert
	caKey = key
	mu.Unlock()
	return nil
}

func getLeafCert(host string) (*tls.Certificate, error) {
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	mu.RLock()
	if c, ok := leafCache[host]; ok {
		mu.RUnlock()
		return c, nil
	}
	parent, pkey := caCert, caKey
	mu.RUnlock()

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: host},
		NotBefore:             time.Now().Add(-1 * time.Hour),
		NotAfter:              time.Now().Add(30 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	if ip := net.ParseIP(host); ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
	} else {
		tmpl.DNSNames = []string{host}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &priv.PublicKey, pkey)
	if err != nil {
		return nil, err
	}
	leaf := &tls.Certificate{Certificate: [][]byte{der, parent.Raw}, PrivateKey: priv}
	mu.Lock()
	leafCache[host] = leaf
	mu.Unlock()
	return leaf, nil
}

func currentRoutingSnapshot() (string, string) {
	mu.RLock()
	p := activeProf
	up := upstreamSpec
	mu.RUnlock()
	return p, up
}

func helloIDFor(prof string) utls.ClientHelloID {
	switch prof {
	case "ios", "safari":
		return utls.HelloIOS_Auto
	case "firefox", "gecko":
		return utls.HelloFirefox_Auto
	case "edge":
		return utls.HelloEdge_Auto
	case "random":
		return utls.HelloRandomizedALPN
	default:
		return utls.HelloChrome_Auto
	}
}

func dialUpstream(ctx context.Context, upstreamUrl, targetAddr string) (net.Conn, error) {
	if upstreamUrl == "" {
		return (&net.Dialer{Timeout: 15 * time.Second}).DialContext(ctx, "tcp", targetAddr)
	}
	u, err := url.Parse(upstreamUrl)
	if err != nil {
		return nil, err
	}
	if strings.HasPrefix(strings.ToLower(u.Scheme), "socks5") {
		var auth *proxy.Auth
		if u.User != nil {
			pw, _ := u.User.Password()
			auth = &proxy.Auth{User: u.User.Username(), Password: pw}
		}
		d, err := proxy.SOCKS5("tcp", u.Host, auth, &net.Dialer{Timeout: 15 * time.Second})
		if err != nil {
			return nil, err
		}
		return d.Dial("tcp", targetAddr)
	}
	conn, err := net.DialTimeout("tcp", u.Host, 15*time.Second)
	if err != nil {
		return nil, err
	}
	req := "CONNECT " + targetAddr + " HTTP/1.1\r\nHost: " + targetAddr + "\r\n"
	if u.User != nil {
		pw, _ := u.User.Password()
		cred := base64.StdEncoding.EncodeToString([]byte(u.User.Username() + ":" + pw))
		req += "Proxy-Authorization: Basic " + cred + "\r\n"
	}
	req += "\r\n"
	if _, err := conn.Write([]byte(req)); err != nil {
		_ = conn.Close()
		return nil, err
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil || resp.StatusCode < 200 || resp.StatusCode >= 300 {
		_ = conn.Close()
		return nil, fmt.Errorf("upstream CONNECT failed")
	}
	return conn, nil
}

func stripHopHeaders(h http.Header) {
	if c := h.Get("Connection"); c != "" {
		for _, f := range strings.Split(c, ",") {
			if f = strings.TrimSpace(f); f != "" {
				h.Del(f)
			}
		}
	}
	for _, k := range hopHeaders {
		h.Del(k)
	}
}

func bodyAllowedForStatus(status int) bool {
	if status >= 100 && status <= 199 {
		return false
	}
	return status != http.StatusNoContent && status != http.StatusNotModified
}

type connCloseBody struct {
	io.ReadCloser
	conn net.Conn
}

func (b *connCloseBody) Close() error {
	var err error
	if b.ReadCloser != nil {
		err = b.ReadCloser.Close()
	}
	if b.conn != nil {
		_ = b.conn.Close()
	}
	return err
}

func handleHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		handleConnect(w, r)
		return
	}
	_, upstreamUrl := currentRoutingSnapshot()
	raw, err := dialUpstream(r.Context(), upstreamUrl, ensurePort(r.Host, "80"))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	defer raw.Close()

	outReq := r.Clone(r.Context())
	outReq.RequestURI = ""
	stripHopHeaders(outReq.Header)
	if err := outReq.Write(raw); err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	resp, err := http.ReadResponse(bufio.NewReader(raw), outReq)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	stripHopHeaders(resp.Header)
	for k, vs := range resp.Header {
		for _, v := range vs {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}

func handleConnect(w http.ResponseWriter, r *http.Request) {
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijack unsupported", http.StatusInternalServerError)
		return
	}
	clientConn, _, err := hj.Hijack()
	if err != nil {
		return
	}
	_, _ = clientConn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))

	host := r.Host
	if !strings.Contains(host, ":") {
		host += ":443"
	}
	tlsConn := tls.Server(clientConn, &tls.Config{
		NextProtos: []string{"http/1.1"},
		GetCertificate: func(info *tls.ClientHelloInfo) (*tls.Certificate, error) {
			name := info.ServerName
			if name == "" {
				name = host
			}
			return getLeafCert(name)
		},
	})
	if err := tlsConn.Handshake(); err != nil {
		_ = tlsConn.Close()
		return
	}
	defer tlsConn.Close()

	br := bufio.NewReader(tlsConn)
	for {
		req, err := http.ReadRequest(br)
		if err != nil {
			return
		}
		if strings.EqualFold(req.Header.Get("Upgrade"), "websocket") {
			tunnelWebSocket(tlsConn, req, host)
			return
		}
		resp, err := doHTTPSRequest(req, host)
		_ = req.Body.Close()
		if err != nil {
			msg := err.Error()
			_, _ = fmt.Fprintf(
				tlsConn,
				"HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/plain\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
				len(msg),
				msg,
			)
			return
		}
		forceClose := req.Close
		err = writeRespToClient(tlsConn, req, resp, forceClose)
		_ = resp.Body.Close()
		if err != nil || forceClose {
			return
		}
	}
}

func writeRespToClient(conn net.Conn, req *http.Request, resp *http.Response, forceClose bool) error {
	resp.ProtoMajor = 1
	resp.ProtoMinor = 1
	resp.Proto = "HTTP/1.1"
	resp.Request = req
	stripHopHeaders(resp.Header)
	if forceClose {
		resp.Close = true
		resp.TransferEncoding = nil
	} else {
		resp.Close = false
		if resp.ContentLength < 0 && bodyAllowedForStatus(resp.StatusCode) && req.Method != http.MethodHead {
			resp.TransferEncoding = []string{"chunked"}
		} else {
			resp.TransferEncoding = nil
		}
	}
	return resp.Write(conn)
}

func tunnelWebSocket(client net.Conn, req *http.Request, targetAddr string) {
	prof, upstreamUrl := currentRoutingSnapshot()
	raw, err := dialUpstream(req.Context(), upstreamUrl, targetAddr)
	if err != nil {
		return
	}
	sni, _, _ := net.SplitHostPort(targetAddr)
	uConn := utls.UClient(raw, &utls.Config{
		ServerName: sni,
		RootCAs:    getRootCAs(),
		NextProtos: []string{"http/1.1"},
	}, helloIDFor(prof))
	if err := uConn.Handshake(); err != nil {
		_ = raw.Close()
		return
	}
	defer uConn.Close()

	req.URL.Scheme = "https"
	req.URL.Host = req.Host
	req.RequestURI = ""
	if err := req.Write(uConn); err != nil {
		return
	}
	go func() { _, _ = io.Copy(uConn, client) }()
	_, _ = io.Copy(client, uConn)
}

func buildOutboundHTTPSRequest(r *http.Request, targetHost string) *http.Request {
	outReq := r.Clone(r.Context())
	outReq.URL.Scheme = "https"
	h := r.Host
	if h == "" {
		h = targetHost
	}
	outReq.URL.Host = h
	outReq.Host = h
	outReq.RequestURI = ""
	stripHopHeaders(outReq.Header)
	outReq.Header.Del("Host")
	outReq.TransferEncoding = nil
	if r.ContentLength == 0 && len(r.TransferEncoding) == 0 {
		outReq.Body = http.NoBody
		outReq.ContentLength = 0
	} else {
		outReq.ContentLength = r.ContentLength
	}
	return outReq
}

func doHTTPSRequest(r *http.Request, targetHost string) (*http.Response, error) {
	addr := ensurePort(targetHost, "443")
	sni, _, _ := net.SplitHostPort(addr)
	prof, upstreamUrl := currentRoutingSnapshot()
	poolKey := prof + "|" + upstreamUrl + "|" + addr

	// Reuse active HTTP/2 multiplexed connection if available and healthy
	poolMu.Lock()
	cachedCC := h2Pool[poolKey]
	if cachedCC != nil && !cachedCC.CanTakeNewRequest() {
		delete(h2Pool, poolKey)
		cachedCC = nil
	}
	poolMu.Unlock()

	if cachedCC != nil && r.ContentLength == 0 {
		outReq := buildOutboundHTTPSRequest(r, targetHost)
		resp, err := cachedCC.RoundTrip(outReq)
		if err == nil {
			return resp, nil
		}
		poolMu.Lock()
		if h2Pool[poolKey] == cachedCC {
			delete(h2Pool, poolKey)
		}
		poolMu.Unlock()
	}

	raw, err := dialUpstream(r.Context(), upstreamUrl, addr)
	if err != nil {
		return nil, err
	}
	uConn := utls.UClient(raw, &utls.Config{
		ServerName: sni,
		RootCAs:    getRootCAs(),
	}, helloIDFor(prof))
	if err := uConn.Handshake(); err != nil {
		_ = raw.Close()
		return nil, err
	}

	outReq := buildOutboundHTTPSRequest(r, targetHost)
	if uConn.ConnectionState().NegotiatedProtocol == "h2" {
		h2t := &http2.Transport{DisableCompression: true}
		cc, err := h2t.NewClientConn(uConn)
		if err != nil {
			_ = uConn.Close()
			return nil, err
		}
		poolMu.Lock()
		h2Pool[poolKey] = cc
		poolMu.Unlock()
		resp, err := cc.RoundTrip(outReq)
		if err != nil {
			poolMu.Lock()
			if h2Pool[poolKey] == cc {
				delete(h2Pool, poolKey)
			}
			poolMu.Unlock()
			_ = cc.Close()
			return nil, err
		}
		return resp, nil
	}

	outReq.ProtoMajor = 1
	outReq.ProtoMinor = 1
	outReq.Proto = "HTTP/1.1"
	if err := outReq.Write(uConn); err != nil {
		_ = uConn.Close()
		return nil, err
	}
	resp, err := http.ReadResponse(bufio.NewReader(uConn), outReq)
	if err != nil {
		_ = uConn.Close()
		return nil, err
	}
	resp.Body = &connCloseBody{ReadCloser: resp.Body, conn: uConn}
	return resp, nil
}

func ensurePort(host, defPort string) string {
	if strings.Contains(host, ":") {
		return host
	}
	return host + ":" + defPort
}
