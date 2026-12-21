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
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/whitebyte0/martian/v3/martiantest"
	"github.com/whitebyte0/martian/v3/mitm"
)

// The tests of this file are scenarios for paths the suite did not run.

// The first connection to the origin cannot be written to: the request goes
// out again on a new one, and the client is none the wiser.
func TestRawAnalysisRequestSentAgainWhenAWriteFails(t *testing.T) {
	const response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
	got := make(chan []byte, 2)
	o, setHandler := pendingOrigin(t)
	request := "GET / HTTP/1.1\r\nHost: " + o + "\r\n\r\n"
	setHandler(canned(t, len(request), response, got))

	p, addr := rawProxy(t)
	var dials int32
	p.SetRawDialContext(func(ctx context.Context, network, a, scheme string) (net.Conn, error) {
		if atomic.AddInt32(&dials, 1) == 1 {
			// A connection that is closed already: nothing can be written.
			c1, c2 := net.Pipe()
			c1.Close()
			c2.Close()
			return c1, nil
		}
		return net.Dial(network, a)
	})

	conn := dialProxy(t, addr)
	write(t, conn, toProxy(request, o))
	select {
	case b := <-got:
		if string(b) != request {
			t.Errorf("the origin received %q, want %q", b, request)
		}
	case <-time.After(rawTestTimeout):
		t.Fatal("the origin did not receive the request")
	}
	if r := readFull(t, conn, len(response)); r != response {
		t.Errorf("the client received %q, want %q", r, response)
	}
	if n := atomic.LoadInt32(&dials); n != 2 {
		t.Errorf("the proxy dialed %d times, want twice", n)
	}
}

// A client that sends the beginning of a request and closes the connection
// anyway: what it sent is passed on before the connection goes away.
func TestRawAnalysisUnfinishedLineIsPassedOn(t *testing.T) {
	const response = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"
	got := make(chan string, 1)
	o, setHandler := pendingOrigin(t)
	setHandler(func(conn net.Conn) {
		br := bufio.NewReader(conn)
		if _, err := http.ReadRequest(br); err != nil {
			return
		}
		io.WriteString(conn, response)
		// What comes after the first request. An origin does not wait
		// forever for a request line that is not finished.
		conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		rest, _ := io.ReadAll(br)
		got <- string(rest)
	})

	_, addr := rawProxy(t)
	conn := dialProxy(t, addr)
	write(t, conn, toProxy("GET / HTTP/1.1\r\nHost: "+o+"\r\n\r\n", o))
	if r := readFull(t, conn, len(response)); r != response {
		t.Fatalf("the client received %q, want %q", r, response)
	}
	write(t, conn, "GET /next HTTP/1.1") // no end of line
	conn.Close()

	select {
	case rest := <-got:
		if rest != "GET /next HTTP/1.1" {
			t.Errorf("the origin received %q after the first request, want the line the client sent", rest)
		}
	case <-time.After(rawTestTimeout):
		t.Fatal("the origin's connection stayed open")
	}
}

// The origin ended the connection with its response. What the client sends
// after that goes nowhere.
func TestRawAnalysisLateRequestIsDropped(t *testing.T) {
	const response = "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
	got := make(chan string, 1)
	o, setHandler := pendingOrigin(t)
	setHandler(func(conn net.Conn) {
		br := bufio.NewReader(conn)
		if _, err := http.ReadRequest(br); err != nil {
			return
		}
		io.WriteString(conn, response)
		conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		rest, _ := io.ReadAll(br)
		got <- string(rest)
	})

	_, addr := rawProxy(t)
	conn := dialProxy(t, addr)
	write(t, conn, toProxy("GET / HTTP/1.1\r\nHost: "+o+"\r\n\r\n", o))
	if r := readFull(t, conn, len(response)); r != response {
		t.Fatalf("the client received %q, want %q", r, response)
	}
	// The response said the connection is over; the client sends anyway.
	time.Sleep(400 * time.Millisecond)
	write(t, conn, "GET /late HTTP/1.1\r\nHost: "+o+"\r\n\r\n")
	time.Sleep(200 * time.Millisecond)
	conn.Close()

	select {
	case rest := <-got:
		if rest != "" {
			t.Errorf("the origin received %q after the connection was over", rest)
		}
	case <-time.After(rawTestTimeout):
		t.Fatal("the origin's connection stayed open")
	}
}

// The client goes away while a response is still coming: the proxy stops
// reading the origin at once.
func TestRawAnalysisDownloadAbandonedByTheClient(t *testing.T) {
	stopped := make(chan struct{}, 1)
	o := origin(t, func(conn net.Conn) {
		defer func() { stopped <- struct{}{} }()
		io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 1073741824\r\n\r\n")
		buf := bytes.Repeat([]byte("x"), 32*1024)
		for {
			if _, err := conn.Write(buf); err != nil {
				return
			}
		}
	})

	_, addr := rawProxy(t)
	conn := dialProxy(t, addr)
	write(t, conn, toProxy("GET / HTTP/1.1\r\nHost: "+o+"\r\n\r\n", o))
	readFull(t, conn, 64*1024)
	conn.Close()

	select {
	case <-stopped:
	case <-time.After(2 * time.Second):
		t.Fatal("the origin was still sending 2s after the client was gone")
	}
}

// seekable is a body a modifier can put back in place of the one it read
// and read again from the start.
type seekable struct {
	io.Reader
	io.Seeker
}

func (seekable) Close() error { return nil }

// A modifier that reads a body and puts a seekable one back: when its
// content is what was read the message goes out as it came, and otherwise
// the new content does, with the framing of the message.
func TestRawAnalysisModifierPutsBackSeekableBody(t *testing.T) {
	const response = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"
	// The chunk lines are not what net/http writes.
	const request = "POST / HTTP/1.1\r\nHost: ORIGIN\r\nTransfer-Encoding: chunked\r\n\r\n3;ext=1\r\nabc\r\n0\r\n\r\n"
	cases := []struct {
		name string
		body string // what the modifier puts back
		want string // what the origin receives
	}{
		{"the content is what was read", "abc", request},
		{"the content was changed", "xyz",
			"POST / HTTP/1.1\r\nHost: ORIGIN\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nxyz\r\n0\r\n\r\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := make(chan []byte, 1)
			o, setHandler := pendingOrigin(t)
			want := strings.ReplaceAll(tc.want, "ORIGIN", o)
			setHandler(canned(t, len(want), response, got))

			p, addr := rawProxy(t)
			tm := martiantest.NewModifier()
			tm.RequestFunc(func(req *http.Request) {
				io.ReadAll(req.Body)
				r := bytes.NewReader([]byte(tc.body))
				req.Body = seekable{r, r}
			})
			p.SetRequestModifier(tm)

			conn := dialProxy(t, addr)
			write(t, conn, toProxy(strings.ReplaceAll(request, "ORIGIN", o), o))
			select {
			case b := <-got:
				if string(b) != want {
					t.Errorf("the origin received %q, want %q", b, want)
				}
			case <-time.After(rawTestTimeout):
				t.Fatal("the origin did not receive the request")
			}
			if r := readFull(t, conn, len(response)); r != response {
				t.Errorf("the client received %q, want %q", r, response)
			}
		})
	}
}

// A request target net/http does not parse may still be one the origin
// understands: it reaches the origin. Of an absolute-form one, the origin
// gets what follows the authority, as it was written. One with no authority
// at all is what a client writes to an origin server: it comes through a
// tunnel, where that is what the request line looks like.
func TestRawAnalysisTargetsNetHTTPRejects(t *testing.T) {
	const response = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"
	for _, tc := range []struct {
		line, originLine string
		tunnel           bool // the request comes through a MITM'd connection
	}{
		{"GET /a%zz HTTP/1.1", "GET /a%zz HTTP/1.1", false},
		{"OPTIONS * HTTP/1.1", "OPTIONS * HTTP/1.1", true},
		{"GET http://user:pw@ORIGIN/p HTTP/1.1", "GET /p HTTP/1.1", false},
	} {
		t.Run(tc.line, func(t *testing.T) {
			var o, toOrigin, toClient string
			request := tc.line + "\r\nHost: ORIGIN\r\n\r\n"
			sent := tc.originLine + "\r\nHost: ORIGIN\r\n\r\n"
			if tc.tunnel {
				o, toOrigin, toClient = mitmWireSent(t, request, sent, response)
			} else {
				_, addr := rawProxy(t)
				o, toOrigin, toClient = wireSent(t, addr, request, sent, response)
			}
			if want := strings.ReplaceAll(sent, "ORIGIN", o); toOrigin != want {
				t.Errorf("the origin received\n got %q\nwant %q", toOrigin, want)
			}
			if toClient != response {
				t.Errorf("the client received %q, want %q", toClient, response)
			}
		})
	}
}

// An https request through an upstream proxy: CONNECT makes the tunnel, and
// the proxy speaks TLS with the origin through it.
func TestRawAnalysisThroughUpstreamProxyToTLS(t *testing.T) {
	if *withHandler {
		t.Skip("skipping in handler mode")
	}
	ca, priv, err := mitm.NewAuthority("localhost", "Origin", time.Hour)
	if err != nil {
		t.Fatalf("mitm.NewAuthority(): %v", err)
	}
	cfg, err := mitm.NewConfig(ca, priv)
	if err != nil {
		t.Fatalf("mitm.NewConfig(): %v", err)
	}

	const response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
	got := make(chan []byte, 1)
	var handle func(net.Conn)
	o := tlsOrigin(t, cfg, func(c net.Conn) { handle(c) })
	_, port, _ := net.SplitHostPort(o)
	// The client writes the address in the request line, as to a proxy; the
	// origin, at the end of the tunnel, gets only the path.
	handle = canned(t, len("GET /p HTTP/1.1\r\nHost: localhost:"+port+"\r\n\r\n"), response, got)

	// The upstream proxy is whatever makes a tunnel once it had CONNECT.
	connects := make(chan string, 2)
	upstream := func(conn net.Conn) {
		br := bufio.NewReader(conn)
		req, err := http.ReadRequest(br)
		if err != nil {
			return
		}
		connects <- req.RequestURI
		target, err := net.Dial("tcp", req.Host)
		if err != nil {
			return
		}
		defer target.Close()
		io.WriteString(conn, "HTTP/1.1 200 Connection established\r\n\r\n")
		go func() {
			io.Copy(target, br)
			target.Close()
		}()
		io.Copy(conn, target)
	}
	httpUpstream := origin(t, upstream)
	httpsUpstream := tlsServe(t, selfSigned(t), upstream)

	cases := []struct{ scheme, address string }{
		{"http", httpUpstream},
		{"https", httpsUpstream},
	}
	for _, tc := range cases {
		t.Run("upstream proxy over "+tc.scheme, func(t *testing.T) {
			p, addr := rawProxy(t)
			p.SetUpstreamProxy(&url.URL{Scheme: tc.scheme, Host: tc.address})
			p.SetRoundTripper(&http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}})

			conn := dialProxy(t, addr)
			write(t, conn, "GET https://localhost:"+port+"/p HTTP/1.1\r\nHost: localhost:"+port+"\r\n\r\n")
			select {
			case c := <-connects:
				if c != "localhost:"+port {
					t.Errorf("the upstream proxy was asked to CONNECT %q, want %q", c, "localhost:"+port)
				}
			case <-time.After(rawTestTimeout):
				t.Fatal("the upstream proxy did not receive CONNECT")
			}
			select {
			case b := <-got:
				if want := "GET /p HTTP/1.1\r\nHost: localhost:" + port + "\r\n\r\n"; string(b) != want {
					t.Errorf("the origin received %q, want %q", b, want)
				}
			case <-time.After(rawTestTimeout):
				t.Fatal("the origin did not receive the request")
			}
			if r := readFull(t, conn, len(response)); r != response {
				t.Errorf("the client received %q, want %q", r, response)
			}
		})
	}
}

// The function that names the upstream proxy may read the request, as
// http.ProxyFromEnvironment does: a stream that is passed on untouched is
// not a request that can be parsed, but it is asked for with a request all
// the same.
func TestRawAnalysisRawStreamAsksTheProxyFuncWithARequest(t *testing.T) {
	o := origin(t, func(conn net.Conn) { io.Copy(io.Discard, conn) })

	seen := make(chan *url.URL, 1)
	p, addr := rawProxy(t)
	p.SetUpstreamProxyFunc(func(req *http.Request) (*url.URL, error) {
		seen <- req.URL // a nil request would bring the proxy down here
		return nil, nil
	})

	conn := dialProxy(t, addr)
	write(t, conn, "NOT-HTTP http://"+o+"/x HTTP/1.1\r\nHost: "+o+"\r\n\r\n")
	conn.Close()

	select {
	case u := <-seen:
		if u == nil || u.Host != o || u.Scheme != "http" {
			t.Errorf("the function was asked with %v, want a request for http://%s", u, o)
		}
	case <-time.After(rawTestTimeout):
		t.Fatal("the function was not asked")
	}
}

// A browser writes the address in the request line of a plain http request,
// as clients do to a proxy. An origin server gets the line with only the
// path, as a browser writes it to one; a proxy the request goes through gets
// it with the address.
func TestRawAnalysisAbsoluteFormIsSentInOriginForm(t *testing.T) {
	const response = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"

	t.Run("to an origin server", func(t *testing.T) {
		got := make(chan []byte, 1)
		o, setHandler := pendingOrigin(t)
		want := "GET /p%20ath?q=1 HTTP/1.1\r\nHost: " + o + "\r\nAccept: */*\r\nX-Trace:   keep  \r\n\r\n"
		setHandler(canned(t, len(want), response, got))

		_, addr := rawProxy(t)
		conn := dialProxy(t, addr)
		write(t, conn, "GET http://"+o+"/p%20ath?q=1 HTTP/1.1\r\nHost: "+o+"\r\nAccept: */*\r\nX-Trace:   keep  \r\n\r\n")
		select {
		case b := <-got:
			if string(b) != want {
				t.Errorf("the origin received %q, want %q", b, want)
			}
		case <-time.After(rawTestTimeout):
			t.Fatal("the origin did not receive the request")
		}
		readFull(t, conn, len(response))
	})

	t.Run("through an upstream proxy", func(t *testing.T) {
		lines := make(chan string, 1)
		up := origin(t, func(conn net.Conn) {
			req, err := http.ReadRequest(bufio.NewReader(conn))
			if err != nil {
				return
			}
			lines <- req.RequestURI
			io.WriteString(conn, response)
		})
		p, addr := rawProxy(t)
		p.SetUpstreamProxy(&url.URL{Scheme: "http", Host: up})

		conn := dialProxy(t, addr)
		write(t, conn, "GET http://example.test/p%20ath?q=1 HTTP/1.1\r\nHost: example.test\r\n\r\n")
		readFull(t, conn, len(response))
		select {
		case r := <-lines:
			if want := "http://example.test/p%20ath?q=1"; r != want {
				t.Errorf("the upstream proxy received %q, want %q", r, want)
			}
		case <-time.After(rawTestTimeout):
			t.Fatal("the upstream proxy did not receive the request")
		}
	})
}

// tlsServe starts a TLS listener with cfg, whose connections go to handle,
// and returns its address.
func tlsServe(t *testing.T, cfg *tls.Config, handle func(net.Conn)) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen(): %v", err)
	}
	ln := tls.NewListener(l, cfg)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				handle(conn)
			}()
		}
	}()
	t.Cleanup(func() { l.Close() })
	return l.Addr().String()
}

// selfSigned returns a TLS config with a certificate of its own, valid for
// the loopback address: it is served whether or not a name was asked for.
func selfSigned(t *testing.T) *tls.Config {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey(): %v", err)
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "test"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:     []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("x509.CreateCertificate(): %v", err)
	}
	return &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: priv}}}
}
