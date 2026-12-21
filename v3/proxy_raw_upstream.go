// Copyright 2025 whitebyte0. All rights reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package martian

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/whitebyte0/martian/v3/nosigpipe"
)

// target returns where req is sent: where its URL says. The Host field does
// not say where a request is sent; inside a tunnel, where the request line has
// a path for a target, newRequest made it the host of the URL.
func (s *rawSession) target(req *http.Request) (rawTarget, error) {
	switch req.URL.Scheme {
	case "http", "https":
	default:
		return rawTarget{}, fmt.Errorf("martian: unsupported scheme: %q", req.URL.Scheme)
	}
	host := req.URL.Host
	if host == "" {
		return rawTarget{}, fmt.Errorf("http: no Host in request URL")
	}
	hostname, port := splitHostPort(host)
	if port == "" {
		port = defaultPort(req.URL.Scheme)
	}
	t := rawTarget{scheme: req.URL.Scheme, addr: net.JoinHostPort(hostname, port)}

	if s.p.proxyURL != nil {
		u, err := s.p.proxyURL(req)
		if err != nil {
			return rawTarget{}, err
		}
		if u != nil {
			switch u.Scheme {
			case "http", "https", "socks5":
			default:
				return rawTarget{}, fmt.Errorf("martian: unsupported proxy scheme: %s", u.Scheme)
			}
			t.proxy = u
			t.via = u.String()
			// Through an HTTP proxy, plain http requests are sent to the
			// proxy with an absolute-form request line.
			t.absForm = req.URL.Scheme == "http" && u.Scheme != "socks5"
		}
	}
	t.key = t.scheme + "://" + t.addr + " via " + t.via
	return t, nil
}

func splitHostPort(host string) (hostname, port string) {
	hostname, port, err := net.SplitHostPort(host)
	if err != nil {
		return host, ""
	}
	return hostname, port
}

// hostAuthority is the host a Host field names. The proxy ends a line by CRLF
// or by LF alone, but no host has a CR in it: a field that runs on past a bare
// CR names the host that ends there, as a server that ends lines at a bare CR
// reads it.
func hostAuthority(host string) string {
	if i := strings.IndexAny(host, "\r\n"); i >= 0 {
		host = host[:i]
	}
	return strings.TrimSpace(host)
}

// defaultPort returns the port a request for scheme goes to when none is named.
func defaultPort(scheme string) string {
	if scheme == "https" {
		return "443"
	}
	return "80"
}

// acquire returns a connection to the target of ex. A session keeps one
// connection at a time; a connection to another target is dropped first, and
// the responses still pending on it are waited for, for a bounded time.
func (s *rawSession) acquire(ex *rawExchange) (*rawUpstream, error) {
	s.mu.Lock()
	if up := s.up; up != nil && up.target.key == ex.target.key && !up.closed {
		s.mu.Unlock()
		return up, nil
	}
	old := s.up
	s.up = nil
	s.mu.Unlock()

	if old != nil {
		s.retire(old)
	}

	up, err := s.dial(ex.req.Context(), ex.target)
	if err != nil {
		return nil, err
	}
	if err := s.adopt(up, false); err != nil {
		return nil, err
	}
	return up, nil
}

// responseWaiting reports whether the origin already sent something on up that
// the proxy has not read: a response it made for an earlier request, which
// would go to the next one as that one's. Nothing can be said of a connection
// that served no request, or while its goroutine reads it. What is buffered is
// seen at once; for the rest the connection is waited on as long as
// Proxy.RawStaleCheck says.
func (s *rawSession) responseWaiting(up *rawUpstream) bool {
	wait := s.p.RawStaleCheck
	s.mu.Lock()
	idle := up.sent > 0 && !up.reading && len(up.queue) == 0
	s.mu.Unlock()
	if !idle || wait <= 0 {
		return false
	}
	if up.br.Buffered() > 0 {
		return true
	}
	if err := up.conn.SetReadDeadline(time.Now().Add(wait)); err != nil {
		return false
	}
	defer up.conn.SetReadDeadline(time.Time{})
	_, err := up.br.Peek(1)
	return err == nil
}

// adopt starts the response loop of a new connection, and makes it the
// connection of the session when the session has none. Every connection has
// exactly one loop, whatever else is going on in the session.
func (s *rawSession) adopt(up *rawUpstream, pipe bool) error {
	s.mu.Lock()
	if s.abort {
		s.mu.Unlock()
		up.conn.Close()
		return ErrUpstreamClosed
	}
	if pipe {
		s.pipe = true
	}
	if s.up == nil || s.up.closed {
		s.up = up
	}
	s.mu.Unlock()
	s.cond.Broadcast()

	go s.p.rawUpstreamLoop(s, up)
	return nil
}

// track makes a connection that is being served already the connection of the
// session, when the session has none.
func (s *rawSession) track(up *rawUpstream) {
	s.mu.Lock()
	if s.up == nil || s.up.closed {
		s.up = up
	}
	s.mu.Unlock()
	s.cond.Broadcast()
}

// retire stops a connection from being used and waits, for a bounded time, for
// the responses that are still pending on it.
func (s *rawSession) retire(up *rawUpstream) {
	s.detach(up)
	select {
	case <-up.done:
	case <-time.After(s.p.rawCloseDelay()):
	}
}

// detach stops a connection from being used. Its response loop ends once the
// requests queued on it are answered.
func (s *rawSession) detach(up *rawUpstream) {
	s.mu.Lock()
	if s.up == up {
		s.up = nil
	}
	up.closed = true
	s.mu.Unlock()
	s.cond.Broadcast()
}

func (s *rawSession) dial(ctx context.Context, t rawTarget) (*rawUpstream, error) {
	conn, err := s.p.rawConnect(ctx, t)
	if err != nil {
		return nil, err
	}
	nosigpipe.IgnoreSIGPIPE(conn)
	up := &rawUpstream{
		target: t,
		conn:   conn,
		br:     bufio.NewReader(conn),
		done:   make(chan struct{}),
	}
	up.tls, _ = tlsConn(conn)
	s.mu.Lock()
	s.ups = append(s.ups, up)
	s.mu.Unlock()
	return up, nil
}

// rawConnect connects to a target: with the dial func of the proxy when there
// is one, otherwise directly or through the upstream proxy.
func (p *Proxy) rawConnect(ctx context.Context, t rawTarget) (net.Conn, error) {
	if p.rawDial != nil {
		return p.rawDial(ctx, "tcp", t.addr, t.scheme)
	}
	conn, err := p.rawConnectVia(ctx, t)
	if err != nil || t.scheme != "https" {
		return conn, err
	}
	host, _, err := net.SplitHostPort(t.addr)
	if err != nil {
		host = t.addr
	}
	cfg := p.clientTLSConfig()
	if cfg.ServerName == "" {
		cfg.ServerName = host
	}
	// HTTP/2 is not negotiated: its frames are not HTTP/1.x bytes.
	cfg.NextProtos = []string{"http/1.1"}
	tc := tls.Client(conn, cfg)
	if err := tc.HandshakeContext(ctx); err != nil {
		conn.Close()
		return nil, err
	}
	return tc, nil
}

// rawConnectVia connects to an address directly or through the upstream proxy
// of the proxy. A CONNECT tunnel is left as it is; TLS is set up by the
// caller.
func (p *Proxy) rawConnectVia(ctx context.Context, t rawTarget) (net.Conn, error) {
	if t.proxy == nil {
		return p.dial(ctx, "tcp", t.addr)
	}
	if t.scheme == "http" && t.proxy.Scheme != "socks5" {
		// A plain http request goes to the proxy itself.
		conn, err := p.dial(ctx, "tcp", canonicalAddr(t.proxy))
		if err != nil || t.proxy.Scheme != "https" {
			return conn, err
		}
		cfg := p.clientTLSConfig()
		if cfg.ServerName == "" {
			cfg.ServerName = t.proxy.Hostname()
		}
		tc := tls.Client(conn, cfg)
		if err := tc.HandshakeContext(ctx); err != nil {
			conn.Close()
			return nil, err
		}
		return tc, nil
	}

	req := &http.Request{Method: http.MethodConnect, URL: &url.URL{Host: t.addr}, Host: t.addr}
	var (
		res  *http.Response
		conn net.Conn
		err  error
	)
	switch t.proxy.Scheme {
	case "http", "https":
		res, conn, err = p.connectHTTP(req, t.proxy)
	case "socks5":
		res, conn, err = p.connectSOCKS5(req, t.proxy)
	}
	if err != nil {
		return nil, err
	}
	res.Body.Close()
	if conn == nil || res.StatusCode/100 != 2 {
		// The upstream proxy did not make the tunnel. Its answer is not a
		// connection to speak TLS on.
		if conn != nil {
			conn.Close()
		}
		return nil, fmt.Errorf("martian: CONNECT rejected with status code: %d", res.StatusCode)
	}
	return conn, nil
}

func canonicalAddr(u *url.URL) string {
	port := u.Port()
	if port == "" {
		port = defaultPort(u.Scheme)
	}
	return net.JoinHostPort(u.Hostname(), port)
}
