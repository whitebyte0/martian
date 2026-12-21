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
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/url"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/whitebyte0/martian/v3/mitm"
)

// The tests of this file are scenarios the suite did not have. Each states
// the behaviour the proxy must have.

// listeningProxy starts a proxy with RawHTTP set, like rawProxy, and returns
// it with its listener. The proxy is not closed when the test ends: a proxy
// with a goroutine that hangs would keep the test from finishing. closeProxy
// closes it, and fails the test when that hangs.
func listeningProxy(t *testing.T) (*Proxy, net.Listener) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen(): %v", err)
	}
	p := NewProxy()
	p.RawHTTP = true
	p.RawGracePeriod = 100 * time.Millisecond
	p.RawCloseDelay = 3 * time.Second
	go p.Serve(l)
	t.Cleanup(func() { l.Close() })
	return p, l
}

func closeProxy(t *testing.T, p *Proxy) {
	t.Helper()
	closed := make(chan struct{})
	go func() {
		p.Close()
		close(closed)
	}()
	select {
	case <-closed:
	case <-time.After(3 * time.Second):
		t.Errorf("Proxy.Close() did not return: %d goroutine(s) of the proxy are still running:\n%s",
			len(rawStacks()), rawStacks())
	}
}

// rawStacks returns the stacks of the goroutines that run the raw engine.
func rawStacks() []string {
	buf := make([]byte, 1<<20)
	for {
		n := runtime.Stack(buf, true)
		if n < len(buf) {
			var found []string
			for _, g := range strings.Split(string(buf[:n]), "\n\n") {
				if strings.Contains(g, "(*rawSession).") || strings.Contains(g, ").rawUpstreamLoop(") ||
					strings.Contains(g, ").handleRaw(") {
					found = append(found, g)
				}
			}
			return found
		}
		buf = make([]byte, 2*len(buf))
	}
}

func rawGoroutines() int { return len(rawStacks()) }

// waitRawGoroutines waits until the raw engine runs no more goroutines than
// it ran when before was counted.
func waitRawGoroutines(t *testing.T, before int) {
	t.Helper()
	for i := 0; i < 300 && rawGoroutines() > before; i++ {
		time.Sleep(10 * time.Millisecond)
	}
	if stacks := rawStacks(); len(stacks) > before {
		t.Errorf("%d goroutine(s) of the proxy are still running:\n%s", len(stacks)-before, strings.Join(stacks, "\n"))
	}
}

// stoppable returns a channel that is closed when the test ends, or when the
// func returned is called, whichever comes first.
func stoppable(t *testing.T) (<-chan struct{}, func()) {
	t.Helper()
	stop := make(chan struct{})
	var once sync.Once
	stopNow := func() { once.Do(func() { close(stop) }) }
	t.Cleanup(stopNow)
	return stop, stopNow
}

// afterResponse passes a connection on to TLS once the response to a
// request ahead of it was read and dropped: the client of a CONNECT tunnel
// that starts its handshake before it has the response takes that response
// out of the stream, ahead of the TLS records.
type afterResponse struct {
	net.Conn
	once sync.Once
	err  error
}

func (c *afterResponse) Read(p []byte) (int, error) {
	c.once.Do(c.readResponse)
	if c.err != nil {
		return 0, c.err
	}
	return c.Conn.Read(p)
}

func (c *afterResponse) readResponse() {
	var head []byte
	for !bytes.HasSuffix(head, []byte("\r\n\r\n")) {
		b := make([]byte, 1)
		if _, c.err = io.ReadFull(c.Conn, b); c.err != nil {
			return
		}
		head = append(head, b...)
	}
}

// The origin closed the connection a request was sent on again, and is not
// there anymore to send it to: the client gets one error response, and the
// connection is over after it, as that response says.
func TestRawAnalysisRetryWhenOriginIsGone(t *testing.T) {
	const response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen(): %v", err)
	}
	request := "GET / HTTP/1.1\r\nHost: " + l.Addr().String() + "\r\n\r\n"
	served := make(chan struct{})
	go func() {
		defer close(served)
		conn, err := l.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		b := make([]byte, len(request))
		if _, err := io.ReadFull(conn, b); err != nil {
			return
		}
		io.WriteString(conn, response)
		// The connection goes with the response: it is gone when it is reused.
	}()

	_, addr := rawProxy(t)
	conn := dialProxy(t, addr)
	write(t, conn, toProxy(request, l.Addr().String()))
	if r := readFull(t, conn, len(response)); r != response {
		t.Fatalf("the client received %q, want %q", r, response)
	}
	<-served
	l.Close()

	write(t, conn, toProxy(request, l.Addr().String()))
	br := bufio.NewReader(conn)
	res, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatalf("http.ReadResponse(): %v", err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusBadGateway {
		t.Errorf("status = %d, want 502: the request could not be sent again", res.StatusCode)
	}
	if !res.Close {
		t.Error("the error response does not end the connection")
	}
	if err := conn.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatalf("SetReadDeadline(): %v", err)
	}
	// Whatever follows the response is a response to no request.
	if rest, _ := io.ReadAll(br); len(rest) > 0 {
		t.Errorf("the client received more after the error response: %q", rest)
	}
}

// A request with a body cannot be sent twice. On a connection the origin
// closed, the client gets one error response, and nothing after it: that
// response said the connection is over.
func TestRawAnalysisErrorResponseEndsTheConnection(t *testing.T) {
	const response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen(): %v", err)
	}
	request := "POST / HTTP/1.1\r\nHost: " + l.Addr().String() + "\r\nContent-Length: 4\r\n\r\nbody"
	served := make(chan struct{})
	go func() {
		defer close(served)
		conn, err := l.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		b := make([]byte, len(request))
		if _, err := io.ReadFull(conn, b); err != nil {
			return
		}
		io.WriteString(conn, response)
	}()

	_, addr := rawProxy(t)
	conn := dialProxy(t, addr)
	write(t, conn, toProxy(request, l.Addr().String()))
	if r := readFull(t, conn, len(response)); r != response {
		t.Fatalf("the client received %q, want %q", r, response)
	}
	<-served

	write(t, conn, toProxy(request, l.Addr().String())) // the origin's connection is gone
	br := bufio.NewReader(conn)
	res, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatalf("http.ReadResponse(): %v", err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusBadGateway {
		t.Errorf("status = %d, want 502", res.StatusCode)
	}
	if err := conn.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatalf("SetReadDeadline(): %v", err)
	}
	if rest, _ := io.ReadAll(br); len(rest) > 0 {
		t.Errorf("the client received more after the error response: %q", rest)
	}
}

// An origin that answers a request asking to switch protocols with an
// ordinary response does not switch: the client side must not keep waiting
// for a 101 that is not coming.
func TestRawAnalysisUpgradeAnsweredNormally(t *testing.T) {
	const refused = "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n"
	const response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
	got := make(chan string, 2)
	stop, _ := stoppable(t)
	o, setHandler := pendingOrigin(t)
	upgrade := "GET /socket HTTP/1.1\r\nHost: " + o + "\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n"
	next := "GET / HTTP/1.1\r\nHost: " + o + "\r\n\r\n"
	setHandler(func(conn net.Conn) {
		go func() {
			<-stop
			conn.Close()
		}()
		br := bufio.NewReader(conn)
		for {
			req, err := http.ReadRequest(br)
			if err != nil {
				return
			}
			got <- req.RequestURI
			if req.Header.Get("Upgrade") != "" {
				io.WriteString(conn, refused)
			} else {
				io.WriteString(conn, response)
			}
		}
	})

	before := rawGoroutines()
	p, l := listeningProxy(t)
	conn := dialProxy(t, l.Addr().String())
	write(t, conn, toProxy(upgrade, o))
	select {
	case r := <-got:
		if r != "/socket" {
			t.Fatalf("the origin received a request for %q", r)
		}
	case <-time.After(rawTestTimeout):
		t.Fatal("the origin did not receive the request")
	}
	if r := readFull(t, conn, len(refused)); r != refused {
		t.Fatalf("the client received %q, want %q", r, refused)
	}

	write(t, conn, toProxy(next, o))
	select {
	case r := <-got:
		if r != "/" {
			t.Errorf("the origin received a request for %q, want /", r)
		}
	case <-time.After(2 * time.Second):
		t.Error("the proxy did not forward the request that came after the refused switch:" +
			" its client side still waits for a 101")
		closeProxy(t, p)
		return
	}
	if r := readFull(t, conn, len(response)); r != response {
		t.Errorf("the client received %q, want %q", r, response)
	}

	conn.Close()
	closeProxy(t, p)
	waitRawGoroutines(t, before)
}

// The client is gone for good, its connection broken off, when the origin
// confirms the switch: nothing may keep waiting for it.
func TestRawAnalysisClientGoneBeforeTheSwitch(t *testing.T) {
	const switching = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: echo\r\nConnection: Upgrade\r\n\r\n"
	got := make(chan struct{}, 1)
	switched := make(chan struct{})
	stop, stopNow := stoppable(t)
	o, setHandler := pendingOrigin(t)
	request := "GET /up HTTP/1.1\r\nHost: " + o + "\r\nConnection: Upgrade\r\nUpgrade: echo\r\n\r\n"
	setHandler(func(conn net.Conn) {
		go func() {
			<-stop
			conn.Close()
		}()
		b := make([]byte, len(request))
		if _, err := io.ReadFull(conn, b); err != nil {
			return
		}
		got <- struct{}{}
		// The switch is confirmed once the client is gone.
		time.Sleep(300 * time.Millisecond)
		io.WriteString(conn, switching)
		switched <- struct{}{}
		io.Copy(io.Discard, conn)
	})

	before := rawGoroutines()
	p, l := listeningProxy(t)
	conn := dialProxy(t, l.Addr().String())
	// The client's close breaks its connection off, so that the proxy cannot
	// write to it anymore.
	if tc, ok := conn.(*net.TCPConn); ok {
		tc.SetLinger(0)
	}
	write(t, conn, toProxy(request, o))
	// The request is at the origin before the connection goes away.
	select {
	case <-got:
	case <-time.After(rawTestTimeout):
		t.Fatal("the origin did not receive the request")
	}
	conn.Close()
	<-switched
	time.Sleep(300 * time.Millisecond)

	closeProxy(t, p)
	stopNow()
	waitRawGoroutines(t, before)
}

// An upstream proxy that refuses a CONNECT has said no: the proxy must not
// go on using that connection as if it were the tunnel it asked for.
func TestRawAnalysisUpstreamProxyRefusesConnect(t *testing.T) {
	const refused = "HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n"
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen(): %v", err)
	}
	t.Cleanup(func() { l.Close() })
	after := make(chan int, 1)
	go func() {
		conn, err := l.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		br := bufio.NewReader(conn)
		if _, err := http.ReadRequest(br); err != nil {
			after <- -1
			return
		}
		io.WriteString(conn, refused)
		// Whatever the proxy sends once it has the refusal.
		buf := make([]byte, 4096)
		n, _ := br.Read(buf)
		after <- n
	}()

	p, addr := rawProxy(t)
	p.SetUpstreamProxy(&url.URL{Scheme: "http", Host: l.Addr().String()})
	conn := dialProxy(t, addr)
	write(t, conn, "GET https://example.test/ HTTP/1.1\r\nHost: example.test\r\n\r\n")
	res, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatalf("http.ReadResponse(): %v", err)
	}
	res.Body.Close()
	t.Logf("the client received %d %s", res.StatusCode, res.Status)

	select {
	case n := <-after:
		if n < 0 {
			t.Fatal("the upstream proxy did not receive the CONNECT request")
		}
		if n != 0 {
			t.Errorf("the upstream proxy received %d more bytes after it refused the CONNECT:"+
				" the proxy used the refused connection as a tunnel", n)
		}
	case <-time.After(rawTestTimeout):
		t.Fatal("the upstream proxy was not asked at all")
	}
}

// The client went away while the origin was still to answer. The proxy holds
// on to the request for RawCloseDelay only: then the origin connection is
// closed, and with it go the goroutine and the bytes of the request.
func TestRawAnalysisOriginSilentAfterClientGone(t *testing.T) {
	gotHead := make(chan struct{}, 1)
	originDone := make(chan error, 1)
	stop, stopNow := stoppable(t)
	o, setHandler := pendingOrigin(t)
	setHandler(func(conn net.Conn) {
		go func() {
			<-stop
			conn.Close()
		}()
		if _, err := http.ReadRequest(bufio.NewReader(conn)); err != nil {
			return
		}
		gotHead <- struct{}{}
		// The origin never answers: it waits to see the proxy give up.
		buf := make([]byte, 1)
		for {
			if _, err := conn.Read(buf); err != nil {
				originDone <- err
				return
			}
		}
	})

	p, addr := rawProxy(t)
	p.RawCloseDelay = 300 * time.Millisecond
	before := rawGoroutines()
	conn := dialProxy(t, addr)
	write(t, conn, toProxy("GET / HTTP/1.1\r\nHost: "+o+"\r\n\r\n", o))
	select {
	case <-gotHead:
	case <-time.After(rawTestTimeout):
		t.Fatal("the origin did not receive the request")
	}
	conn.Close()

	select {
	case err := <-originDone:
		if err == nil {
			t.Error("the origin's read ended without an error")
		}
	case <-time.After(3 * time.Second):
		t.Errorf("the connection to the origin was still open 3s after the client was gone;" +
			" RawCloseDelay is 300ms")
	}
	stopNow()
	waitRawGoroutines(t, before)
}

// Bytes a client sends together with a CONNECT request, before it has the
// response, are not lost.
func TestRawAnalysisBytesAfterConnectHead(t *testing.T) {
	t.Run("tunnel", func(t *testing.T) {
		o := origin(t, func(conn net.Conn) { io.Copy(conn, conn) })

		_, addr := rawProxy(t)
		conn := dialProxy(t, addr)
		payload := "sent with the request\x00\xff"
		write(t, conn, "CONNECT "+o+" HTTP/1.1\r\nHost: "+o+"\r\n\r\n"+payload)
		if head := readHead(t, conn); !strings.HasPrefix(head, "HTTP/1.1 200") {
			t.Fatalf("the client received %q", head)
		}
		if r := readFull(t, conn, len(payload)); r != payload {
			t.Errorf("the client received %q, want its bytes back", r)
		}
	})

	t.Run("inside MITM", func(t *testing.T) {
		if *withHandler {
			t.Skip("skipping in handler mode")
		}
		ca, priv, err := mitm.NewAuthority("martian.proxy", "Martian Authority", time.Hour)
		if err != nil {
			t.Fatalf("mitm.NewAuthority(): %v", err)
		}
		mc, err := mitm.NewConfig(ca, priv)
		if err != nil {
			t.Fatalf("mitm.NewConfig(): %v", err)
		}
		originCA, originPriv, err := mitm.NewAuthority("localhost", "Origin", time.Hour)
		if err != nil {
			t.Fatalf("mitm.NewAuthority(): %v", err)
		}
		originCfg, err := mitm.NewConfig(originCA, originPriv)
		if err != nil {
			t.Fatalf("mitm.NewConfig(): %v", err)
		}

		got := make(chan []byte, 2)
		const response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
		var handle func(net.Conn)
		o := tlsOrigin(t, originCfg, func(c net.Conn) { handle(c) })
		_, port, _ := net.SplitHostPort(o)
		request := "GET /p HTTP/1.1\r\nHost: localhost:" + port + "\r\n\r\n"
		handle = canned(t, len(request), response, got)

		p, addr := rawProxy(t)
		p.SetMITM(mc)
		roots := x509.NewCertPool()
		roots.AddCert(originCA)
		p.SetRoundTripper(&http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots}})

		conn := dialProxy(t, addr)
		clientRoots := x509.NewCertPool()
		clientRoots.AddCert(ca)
		// The handshake starts without waiting for the response to CONNECT:
		// its first bytes follow the head right away. Only the reading side
		// takes the response out of the stream, ahead of the TLS records.
		write(t, conn, "CONNECT localhost:"+port+" HTTP/1.1\r\nHost: localhost:"+port+"\r\n\r\n")
		tlsconn := tls.Client(&afterResponse{Conn: conn}, &tls.Config{ServerName: "localhost", RootCAs: clientRoots})
		if err := tlsconn.Handshake(); err != nil {
			t.Fatalf("tls handshake: %v", err)
		}
		write(t, tlsconn, request)
		select {
		case b := <-got:
			if string(b) != request {
				t.Errorf("the origin received %q, want %q", b, request)
			}
		case <-time.After(rawTestTimeout):
			t.Fatal("the origin did not receive the request")
		}
		if r := readFull(t, tlsconn, len(response)); r != response {
			t.Errorf("the client received %q, want %q", r, response)
		}
	})
}

// Only a request that is not too much is kept, to be sent twice.
func TestRawAnalysisReplayIsKeptWithinItsLimit(t *testing.T) {
	small := &rawExchange{}
	small.keepReplay(make([]byte, rawMaxReplayBody))
	if small.replay == nil {
		t.Errorf("a request of %d bytes is not kept", rawMaxReplayBody)
	}
	large := &rawExchange{}
	large.keepReplay(make([]byte, rawMaxReplayBody+1))
	if large.replay != nil {
		t.Errorf("a request of %d bytes is kept to be sent twice", rawMaxReplayBody+1)
	}
}

// However a session ends, nothing of it is left running.
func TestRawAnalysisSessionsEndCleanly(t *testing.T) {
	const response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"

	cases := []struct {
		name string
		// request has ORIGIN in place of the origin's address.
		request string
		// echo tells that the origin passes bytes on untouched, as a
		// tunnel's other end does.
		echo bool
		read func(t *testing.T, conn net.Conn)
	}{
		{
			name:    "the client closes an idle connection",
			request: "GET / HTTP/1.1\r\nHost: ORIGIN\r\n\r\n",
			read: func(t *testing.T, conn net.Conn) {
				readFull(t, conn, len(response))
			},
		},
		{
			name:    "the client closes during a download that stalls",
			request: "GET /stall HTTP/1.1\r\nHost: ORIGIN\r\n\r\n",
			read: func(t *testing.T, conn net.Conn) {
				readFull(t, conn, 64*1024)
			},
		},
		{
			name:    "a tunnel, closed by the client",
			request: "CONNECT ORIGIN HTTP/1.1\r\nHost: ORIGIN\r\n\r\n",
			echo:    true,
			read: func(t *testing.T, conn net.Conn) {
				readHead(t, conn)
				write(t, conn, "over the tunnel")
				readFull(t, conn, len("over the tunnel"))
			},
		},
		{
			name:    "switched protocols, closed by the client",
			request: "GET /up HTTP/1.1\r\nHost: ORIGIN\r\nConnection: Upgrade\r\nUpgrade: echo\r\n\r\n",
			read: func(t *testing.T, conn net.Conn) {
				readHead(t, conn)
				write(t, conn, "over the switch")
				readFull(t, conn, len("over the switch"))
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			o := origin(t, func(conn net.Conn) {
				if tc.echo {
					io.Copy(conn, conn)
					return
				}
				br := bufio.NewReader(conn)
				for {
					req, err := http.ReadRequest(br)
					if err != nil {
						return
					}
					if req.Header.Get("Upgrade") != "" {
						io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: echo\r\nConnection: Upgrade\r\n\r\n")
						io.Copy(conn, conn)
						return
					}
					if req.URL.Path == "/stall" {
						io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 104857600\r\n\r\n"+strings.Repeat("x", 64*1024))
						// The rest of the body never comes: the origin waits to
						// see whether the proxy gives up on it.
						io.Copy(io.Discard, conn)
						return
					}
					io.WriteString(conn, response)
				}
			})
			before := rawGoroutines()
			_, addr := rawProxy(t)
			conn := dialProxy(t, addr)
			write(t, conn, toProxy(strings.ReplaceAll(tc.request, "ORIGIN", o), o))
			tc.read(t, conn)
			conn.Close()
			waitRawGoroutines(t, before)
		})
	}
}
