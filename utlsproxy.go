package utlsproxy

import (
	"bufio"
	"bytes"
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
	"strings"
	"sync"
	"time"

	utls "github.com/refraction-networking/utls"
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
)

func GenerateCA() (string, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", err
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "Blast Local TLS CA", Organization: []string{"Blast"}},
		NotBefore:    time.Now().Add(-24 * time.Hour),
		NotAfter:     time.Now().Add(3650 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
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
	if srv != nil {
		_ = srv.Close()
	}
	if ln != nil {
		_ = ln.Close()
	}
}

func SetProfile(profile string) {
	mu.Lock()
	activeProf = strings.ToLower(strings.TrimSpace(profile))
	mu.Unlock()
}

func SetUpstream(upstreamProxy string) {
	mu.Lock()
	upstreamSpec = strings.TrimSpace(upstreamProxy)
	mu.Unlock()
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
	h, _, err := net.SplitHostPort(host)
	if err == nil {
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
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: host},
		NotBefore:    time.Now().Add(-1 * time.Hour),
		NotAfter:     time.Now().Add(30 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{host},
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

func pickHelloID() utls.ClientHelloID {
	mu.RLock()
	p := activeProf
	mu.RUnlock()
	switch p {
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

func dialUpstream(ctx context.Context, targetAddr string) (net.Conn, error) {
	mu.RLock()
	up := upstreamSpec
	mu.RUnlock()
	if up == "" {
		return (&net.Dialer{Timeout: 12 * time.Second}).DialContext(ctx, "tcp", targetAddr)
	}
	u, err := url.Parse(up)
	if err != nil {
		return nil, err
	}
	if strings.HasPrefix(strings.ToLower(u.Scheme), "socks5") {
		var auth *proxy.Auth
		if u.User != nil {
			pw, _ := u.User.Password()
			auth = &proxy.Auth{User: u.User.Username(), Password: pw}
		}
		d, err := proxy.SOCKS5("tcp", u.Host, auth, &net.Dialer{Timeout: 12 * time.Second})
		if err != nil {
			return nil, err
		}
		return d.Dial("tcp", targetAddr)
	}
	conn, err := net.DialTimeout("tcp", u.Host, 12*time.Second)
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

func handleHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		handleConnect(w, r)
		return
	}
	forwardHTTP(w, r, false, r.Host)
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
		rw := &connResponseWriter{conn: tlsConn, header: http.Header{}}
		forwardHTTP(rw, req, true, host)
		_ = req.Body.Close()
	}
}

func tunnelWebSocket(client net.Conn, req *http.Request, targetAddr string) {
	raw, err := dialUpstream(req.Context(), targetAddr)
	if err != nil {
		return
	}
	sni, _, _ := net.SplitHostPort(targetAddr)
	uConn := utls.UClient(raw, &utls.Config{ServerName: sni, NextProtos: []string{"http/1.1"}}, pickHelloID())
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

func forwardHTTP(w http.ResponseWriter, r *http.Request, isHTTPS bool, targetHost string) {
	if !isHTTPS {
		raw, err := dialUpstream(r.Context(), ensurePort(targetHost, "80"))
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		defer raw.Close()
		r.RequestURI = ""
		_ = r.Write(raw)
		resp, err := http.ReadResponse(bufio.NewReader(raw), r)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		defer resp.Body.Close()
		copyResp(w, resp)
		return
	}

	addr := ensurePort(targetHost, "443")
	sni, _, _ := net.SplitHostPort(addr)
	raw, err := dialUpstream(r.Context(), addr)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	uConn := utls.UClient(raw, &utls.Config{ServerName: sni}, pickHelloID())
	if err := uConn.Handshake(); err != nil {
		_ = raw.Close()
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	defer uConn.Close()

	outReq := r.Clone(r.Context())
	outReq.URL.Scheme = "https"
	outReq.URL.Host = r.Host
	outReq.RequestURI = ""

	var resp *http.Response
	if uConn.ConnectionState().NegotiatedProtocol == "h2" {
		h2t := &http2.Transport{}
		cc, err := h2t.NewClientConn(uConn)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		resp, err = cc.RoundTrip(outReq)
	} else {
		if err = outReq.Write(uConn); err == nil {
			resp, err = http.ReadResponse(bufio.NewReader(uConn), outReq)
		}
	}
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	copyResp(w, resp)
}

func ensurePort(host, defPort string) string {
	if strings.Contains(host, ":") {
		return host
	}
	return host + ":" + defPort
}

func copyResp(w http.ResponseWriter, resp *http.Response) {
	for k, vs := range resp.Header {
		for _, v := range vs {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}

type connResponseWriter struct {
	conn        net.Conn
	header      http.Header
	wroteHeader bool
}

func (c *connResponseWriter) Header() http.Header { return c.header }
func (c *connResponseWriter) WriteHeader(code int) {
	if c.wroteHeader {
		return
	}
	c.wroteHeader = true
	var buf bytes.Buffer
	fmt.Fprintf(&buf, "HTTP/1.1 %d %s\r\n", code, http.StatusText(code))
	c.header.Del("Transfer-Encoding")
	if c.header.Get("Connection") == "" {
		c.header.Set("Connection", "close")
	}
	_ = c.header.Write(&buf)
	buf.WriteString("\r\n")
	_, _ = c.conn.Write(buf.Bytes())
}
func (c *connResponseWriter) Write(p []byte) (int, error) {
	if !c.wroteHeader {
		c.WriteHeader(http.StatusOK)
	}
	return c.conn.Write(p)
}
