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
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/whitebyte0/martian/v3/martiantest"
	"github.com/whitebyte0/martian/v3/mitm"
	"github.com/whitebyte0/martian/v3/rawhttp"
)

// putBack is what body-decoding modifiers do: read the body, and put what was
// read back.
func putBack(r io.Reader) (content []byte, body io.ReadCloser) {
	content, _ = io.ReadAll(r)
	return content, io.NopCloser(bytes.NewReader(content))
}

// A body a modifier read and put back is the original one while its content
// is the same, wherever a difference would be; what the modifier put back can
// be read again from the start in every case.
func TestRawBodyChanged(t *testing.T) {
	const content = "0123456789abcdefghijklmnopqrstuvwxyz"
	cases := []struct {
		name    string
		given   string // what the modifier puts back
		differs bool
	}{
		{"the same content", content, false},
		{"a part of it", content[:20], true},
		{"more than it", content + "!", true},
		{"another byte in the first piece", "X" + content[1:], true},
		{"another byte in a later piece", content[:25] + "X" + content[26:], true},
		{"nothing", "", true},
	}
	framings := []struct {
		name string
		raw  string
		term string // the frame's end, after the content
	}{
		{"with a length", content, ""},
		{"chunked", "a\r\n" + content[:10] + "\r\n1a\r\n" + content[10:], "\r\n0\r\n\r\n"},
	}
	for _, framing := range framings {
		for _, tc := range cases {
			t.Run(framing.name+", "+tc.name, func(t *testing.T) {
				orig := rawhttp.NewBody(bufio.NewReader(strings.NewReader(framing.raw)), rawhttp.StructFrame(int64(len(content)), nil))
				if framing.term != "" {
					orig = rawhttp.NewBody(bufio.NewReader(strings.NewReader(framing.raw+framing.term)), rawhttp.StructFrame(-1, []string{"chunked"}))
				}
				if read, err := io.ReadAll(orig); err != nil || string(read) != content {
					t.Fatalf("the original reads as %q, %v", read, err)
				}
				// A reader that gives the content in pieces, as a body that is
				// decoded on the way does.
				var left io.Reader = strings.NewReader(tc.given)
				if len(tc.given) >= 7 {
					left = io.MultiReader(strings.NewReader(tc.given[:7]), strings.NewReader(tc.given[7:]))
				}
				body, changed := bodyChanged(left, orig)
				if changed != tc.differs {
					t.Errorf("bodyChanged() says changed %v, want %v", changed, tc.differs)
				}
				if body == nil {
					if tc.differs {
						t.Fatal("bodyChanged() returned no body for a different one")
					}
					return
				}
				if got, err := io.ReadAll(body); err != nil || string(got) != tc.given {
					t.Errorf("the body left behind reads as %q, %v; want %q", got, err, tc.given)
				}
			})
		}
	}
}

// Modifiers can record a message the way it was sent, and see what a request
// they edit will be forwarded as.
func TestRawHeads(t *testing.T) {
	const response = "HTTP/1.1 200 OK\r\nz-Last: zz\r\ncontent-length: 2\r\n\r\nok"

	var reqHead, resHead, forwarded string
	got := make(chan []byte, 4)
	o, setHandler := pendingOrigin(t)
	request := "POST /p HTTP/1.1\r\nHost: " + o + "\r\ncontent-length: 5\r\nx-A:   1 \r\n\r\nhello"
	wantRequest := "POST /p HTTP/1.1\r\nHost: " + o + "\r\ncontent-length: 5\r\nx-A: 2\r\n\r\nhello"
	setHandler(canned(t, len(wantRequest), response, got))
	// What the client writes, and what the modifier sees it forwarded as: with
	// the URL in the request line, the way a client writes one to a proxy.
	sent, wantSent := toProxy(request, o), toProxy(wantRequest, o)

	p, addr := rawProxy(t)
	tm := martiantest.NewModifier()
	tm.RequestFunc(func(req *http.Request) {
		h, ok := RawRequestHead(req)
		if !ok {
			t.Error("RawRequestHead: got no head")
			return
		}
		reqHead = string(h.Raw)
		base := rawhttp.SnapshotRequest(req)
		req.Header.Set("X-A", "2")
		if out, err := rawhttp.ResolveRequest(h, base, req); err != nil {
			t.Errorf("ResolveRequest: %v", err)
		} else {
			forwarded = string(out)
		}
	})
	tm.ResponseFunc(func(res *http.Response) {
		h, ok := RawResponseHead(res)
		if !ok {
			t.Error("RawResponseHead: got no head")
			return
		}
		resHead = string(h.Raw)
	})
	p.SetRequestModifier(tm)
	p.SetResponseModifier(tm)

	conn := dialProxy(t, addr)
	write(t, conn, sent)
	// A head is the start line and the fields: the body is not part of it.
	wantHead := wantSent[:len(wantSent)-len("hello")]
	if r := waitBytes(t, got); r != wantRequest || forwarded != wantHead {
		t.Errorf("forwarded\nsent %q\n seen %q\nwant %q", r, forwarded, wantRequest)
	}
	if reqHead != sent[:len(sent)-len("hello")] {
		t.Errorf("RawRequestHead = %q, want %q", reqHead, sent)
	}
	if r := readFull(t, conn, len(response)); r != response || resHead != response[:len(response)-2] {
		t.Errorf("response: client got %q, head %q, want %q", r, resHead, response)
	}
}

// A modifier that sets ContentLength from the body it read, the way body
// filters do, leaves a request it did not change as it was.
func TestRawHTTPModifierSetsContentLength(t *testing.T) {
	const response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
	cases := []struct{ name, request string }{
		{"no body", "GET /p?q=1 HTTP/1.1\r\nHost: ORIGIN\r\nX-A: 1\r\n\r\n"},
		{"content-length with leading zero", "POST / HTTP/1.1\r\nHost: ORIGIN\r\nContent-Length: 05\r\n\r\nhello"},
		{"chunked", "POST / HTTP/1.1\r\nHost: ORIGIN\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n"},
		{"chunked with content-length", "POST / HTTP/1.1\r\nHost: ORIGIN\r\nTransfer-Encoding: chunked\r\nContent-Length: 4\r\n\r\n5\r\nhello\r\n0\r\n\r\n"},
		{"chunked with trailer", "POST / HTTP/1.1\r\nHost: ORIGIN\r\nTransfer-Encoding: chunked\r\nTrailer: x-check\r\n\r\n5;ext=1\r\nhello\r\n0\r\nx-check: yes\r\n\r\n"},
	}
	for _, tc := range cases {
		request := tc.request
		t.Run(tc.name, func(t *testing.T) {
			got := make(chan []byte, 4)
			o, setHandler := pendingOrigin(t)
			wire := strings.ReplaceAll(request, "ORIGIN", o)
			setHandler(canned(t, len(wire), response, got))

			p, addr := rawProxy(t)
			tm := martiantest.NewModifier()
			tm.RequestFunc(func(req *http.Request) {
				content, body := putBack(req.Body)
				req.Body = body
				req.ContentLength = int64(len(content))
			})
			p.SetRequestModifier(tm)

			conn := dialProxy(t, addr)
			write(t, conn, toProxy(wire, o))
			if r := waitBytes(t, got); r != wire {
				t.Errorf("the origin received\n got %q\nwant %q", r, wire)
			}
			readFull(t, conn, len(response))
		})
	}
}

// A modifier that reads a body whose framing is broken gets what could be
// read of it. Putting that back is not a change: the bytes go out as they
// came, and what follows them too.
func TestRawHTTPModifierReadsMalformedBody(t *testing.T) {
	const response = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"
	got := make(chan string, 16)
	o := origin(t, relayed(t, response, got))

	p, addr := rawProxy(t)
	tm := martiantest.NewModifier()
	tm.RequestFunc(func(req *http.Request) {
		_, body := putBack(req.Body)
		req.Body = body
	})
	p.SetRequestModifier(tm)

	conn := dialProxy(t, addr)
	wire := "POST / HTTP/1.1\r\nHost: " + o + "\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\nhello=world\r\n\r\nGET /after HTTP/1.1\r\nHost: " + o + "\r\n\r\n"
	write(t, conn, toProxy(wire, o))
	if r := collect(t, got, len(wire)); r != wire {
		t.Errorf("the origin received\n got %q\nwant %q", r, wire)
	}
	readFull(t, conn, len(response))
}

func TestRawHTTPModifierReadsBody(t *testing.T) {
	request := "POST / HTTP/1.1\r\nHost: ORIGIN\r\nTransfer-Encoding: chunked\r\nTrailer: x-check\r\n\r\n5;ext=1\r\nhello\r\n0\r\nx-check: yes\r\n\r\n"
	response := "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nworld\r\n0\r\n\r\n"

	var reqBody, resBody string
	var reqTrailer http.Header
	p, addr := rawProxy(t)
	tm := martiantest.NewModifier()
	tm.RequestFunc(func(req *http.Request) {
		content, body := putBack(req.Body)
		reqBody, req.Body = string(content), body
		reqTrailer = req.Trailer.Clone()
	})
	tm.ResponseFunc(func(res *http.Response) {
		content, body := putBack(res.Body)
		resBody, res.Body = string(content), body
	})
	p.SetRequestModifier(tm)
	p.SetResponseModifier(tm)

	_, toOrigin, toClient := wire(t, addr, request, response)
	o := strings.TrimPrefix(strings.SplitN(strings.SplitN(toOrigin, "Host: ", 2)[1], "\r", 2)[0], "")
	if want := strings.ReplaceAll(request, "ORIGIN", o); toOrigin != want {
		t.Errorf("the origin received\n got %q\nwant %q", toOrigin, want)
	}
	if toClient != response {
		t.Errorf("the client received\n got %q\nwant %q", toClient, response)
	}
	if reqBody != "hello" || resBody != "world" {
		t.Errorf("the modifier saw bodies %q and %q, want %q and %q", reqBody, resBody, "hello", "world")
	}
	if reqTrailer.Get("X-Check") != "yes" {
		t.Errorf("the request trailer is %v", reqTrailer)
	}
}

func TestRawHTTPModifierEdits(t *testing.T) {
	const response = "HTTP/1.1 200 OK\r\nzz: 1\r\nAA:   2  \r\nContent-Length: 2\r\n\r\nok"
	const wantResponse = "HTTP/1.1 404 Not Found\r\nzz: changed\r\nAA:   2  \r\nContent-Length: 2\r\n\r\nok"
	got := make(chan []byte, 4)
	o, setHandler := pendingOrigin(t)
	// Only what changed is written; where it was, and as it was spelled.
	wantRequest := "GET /p?q=1 HTTP/1.1\r\nHost: " + o + "\r\nzz: changed\r\nAA:   2  \r\nx-Keep: k\r\nX-New: n\r\n\r\n"
	setHandler(canned(t, len(wantRequest), response, got))

	p, addr := rawProxy(t)
	tm := martiantest.NewModifier()
	tm.RequestFunc(func(req *http.Request) {
		req.Header.Set("zz", "changed")
		req.Header.Add("X-New", "n")
	})
	tm.ResponseFunc(func(res *http.Response) {
		res.Header.Set("zz", "changed")
		res.StatusCode = http.StatusNotFound
	})
	p.SetRequestModifier(tm)
	p.SetResponseModifier(tm)

	conn := dialProxy(t, addr)
	write(t, conn, toProxy("GET /p?q=1 HTTP/1.1\r\nHost: "+o+"\r\nzz: 1\r\nAA:   2  \r\nx-Keep: k\r\n\r\n", o))
	if r := waitBytes(t, got); r != wantRequest {
		t.Errorf("the origin received\n got %q\nwant %q", r, wantRequest)
	}
	if r := readFull(t, conn, len(wantResponse)); r != wantResponse {
		t.Errorf("the client received\n got %q\nwant %q", r, wantResponse)
	}
}

func TestRawHTTPModifierReplacesBody(t *testing.T) {
	const response = "HTTP/1.1 200 OK\r\nX-Keep: k\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n"
	const wantResponse = "HTTP/1.1 200 OK\r\nContent-Length: 7\r\nX-Keep: k\r\n\r\ngoodbye"
	got := make(chan []byte, 4)
	o, setHandler := pendingOrigin(t)
	wantRequest := "POST / HTTP/1.1\r\nHost: " + o + "\r\ncontent-length: 8\r\n\r\nREPLACED"
	setHandler(canned(t, len(wantRequest), response, got))

	p, addr := rawProxy(t)
	tm := martiantest.NewModifier()
	tm.RequestFunc(func(req *http.Request) {
		io.Copy(io.Discard, req.Body)
		req.Body = io.NopCloser(strings.NewReader("REPLACED"))
		req.ContentLength, req.TransferEncoding = 8, nil
	})
	tm.ResponseFunc(func(res *http.Response) {
		io.Copy(io.Discard, res.Body)
		res.Body = io.NopCloser(strings.NewReader("goodbye"))
		res.ContentLength, res.TransferEncoding = 7, nil
	})
	p.SetRequestModifier(tm)
	p.SetResponseModifier(tm)

	conn := dialProxy(t, addr)
	write(t, conn, toProxy("POST / HTTP/1.1\r\nHost: "+o+"\r\ncontent-length: 5\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n", o))
	if r := waitBytes(t, got); r != wantRequest {
		t.Errorf("the origin received\n got %q\nwant %q", r, wantRequest)
	}
	if r := readFull(t, conn, len(wantResponse)); r != wantResponse {
		t.Errorf("the client received\n got %q\nwant %q", r, wantResponse)
	}
}

// A modifier that fails does not change the message: no warning is added to
// what is forwarded.
func TestRawHTTPModifierErrorLeavesBytesAlone(t *testing.T) {
	request := "GET / HTTP/1.1\r\nHost: ORIGIN\r\nzz: 1\r\nAA:   2  \r\n\r\n"
	response := "HTTP/1.1 200 OK\r\nzz: 1\r\nContent-Length: 2\r\n\r\nok"

	p, addr := rawProxy(t)
	tm := martiantest.NewModifier()
	tm.RequestError(errors.New("request error"))
	tm.ResponseError(errors.New("response error"))
	p.SetRequestModifier(tm)
	p.SetResponseModifier(tm)

	o, toOrigin, toClient := wire(t, addr, request, response)
	if want := strings.ReplaceAll(request, "ORIGIN", o); toOrigin != want {
		t.Errorf("the origin received\n got %q\nwant %q", toOrigin, want)
	}
	if toClient != response {
		t.Errorf("the client received\n got %q\nwant %q", toClient, response)
	}
}

// Where a request is sent is not part of its bytes: a modifier that points
// the dial target elsewhere leaves the Host field alone.
func TestRawHTTPDialTargetChange(t *testing.T) {
	const response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
	gotB := make(chan []byte, 1)
	gotA := make(chan []byte, 1)
	o, handleA := pendingOrigin(t)
	b, handleB := pendingOrigin(t)
	request := "GET / HTTP/1.1\r\nHost: " + o + "\r\nX-A: 1\r\n\r\n"
	handleA(canned(t, len(request), response, gotA))
	handleB(canned(t, len(request), response, gotB))

	p, addr := rawProxy(t)
	tm := martiantest.NewModifier()
	tm.RequestFunc(func(req *http.Request) { req.URL.Host = b })
	p.SetRequestModifier(tm)

	conn := dialProxy(t, addr)
	write(t, conn, toProxy(request, o))
	if r := waitBytes(t, gotB); r != request {
		t.Errorf("origin B received\n got %q\nwant %q", r, request)
	}
	readFull(t, conn, len(response))
	select {
	case r := <-gotA:
		t.Errorf("origin A received %q", r)
	case <-time.After(200 * time.Millisecond):
	}
}

func TestRawSetDialContext(t *testing.T) {
	const response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
	got := make(chan []byte, 1)
	o, setHandler := pendingOrigin(t)
	request := "GET / HTTP/1.1\r\nHost: example.test:8080\r\nX-A: 1\r\n\r\n"
	setHandler(canned(t, len(request), response, got))

	p, addr := rawProxy(t)
	var dialed []string
	p.SetRawDialContext(func(ctx context.Context, network, dialAddr, scheme string) (net.Conn, error) {
		dialed = append(dialed, network+" "+dialAddr+" "+scheme)
		return net.Dial("tcp", o)
	})

	conn := dialProxy(t, addr)
	write(t, conn, toProxy(request, "example.test:8080"))
	if r := waitBytes(t, got); r != request {
		t.Errorf("the origin received %q", r)
	}
	if r := readFull(t, conn, len(response)); r != response {
		t.Errorf("the client received %q", r)
	}
	if len(dialed) != 1 || dialed[0] != "tcp example.test:8080 http" {
		t.Errorf("dialed %q", dialed)
	}
}

func TestRawHTTPSkipRoundTrip(t *testing.T) {
	const response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
	got := make(chan []byte, 1)
	o, setHandler := pendingOrigin(t)
	next := "GET /next HTTP/1.1\r\nHost: " + o + "\r\n\r\n"
	setHandler(canned(t, len(next), response, got))

	p, addr := rawProxy(t)
	tm := martiantest.NewModifier()
	tm.RequestFunc(func(req *http.Request) {
		if req.URL.Path == "/skip" {
			NewContext(req).SkipRoundTrip()
		}
	})
	p.SetRequestModifier(tm)

	conn := dialProxy(t, addr)
	// The body of the skipped request is read all the same.
	write(t, conn, toProxy("POST /skip HTTP/1.1\r\nHost: "+o+"\r\nContent-Length: 5\r\n\r\nhello", o))
	res, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil || res.StatusCode != http.StatusOK {
		t.Fatalf("http.ReadResponse(): %v, %v", res, err)
	}
	res.Body.Close()

	write(t, conn, toProxy(next, o))
	if r := waitBytes(t, got); r != next {
		t.Errorf("the origin received\n got %q\nwant %q", r, next)
	}
	readFull(t, conn, len(response))
}

func TestRawHTTPConnectTunnel(t *testing.T) {
	o := origin(t, func(conn net.Conn) { io.Copy(conn, conn) })

	_, addr := rawProxy(t)
	conn := dialProxy(t, addr)
	write(t, conn, "CONNECT "+o+" HTTP/1.1\r\nHost: "+o+"\r\nProxy-Connection: keep-alive\r\n\r\n")
	if head := readHead(t, conn); !strings.HasPrefix(head, "HTTP/1.1 200") {
		t.Fatalf("the client received %q", head)
	}
	write(t, conn, "anything at all\r\n\x00\x01\xff")
	if r := readFull(t, conn, len("anything at all\r\n\x00\x01\xff")); r != "anything at all\r\n\x00\x01\xff" {
		t.Errorf("the client received %q", r)
	}
}

// tlsOrigin starts an origin that speaks TLS, with certificates of cfg.
func tlsOrigin(t *testing.T, cfg *mitm.Config, handle func(net.Conn)) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen(): %v", err)
	}
	ln := tls.NewListener(l, cfg.TLS())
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

// Inside a MITM'd connection requests are forwarded as they were sent, over
// TLS to the origin.
func TestRawHTTPMITM(t *testing.T) {
	if *withHandler {
		t.Skip("skipping in handler mode")
	}
	mc, ca := mitmAuthority(t)
	originCA, originPriv, err := mitm.NewAuthority("localhost", "Origin", time.Hour)
	if err != nil {
		t.Fatalf("mitm.NewAuthority(): %v", err)
	}
	originCfg, err := mitm.NewConfig(originCA, originPriv)
	if err != nil {
		t.Fatalf("mitm.NewConfig(): %v", err)
	}

	got := make(chan []byte, 2)
	var o, request string
	var handle func(net.Conn)
	o = tlsOrigin(t, originCfg, func(c net.Conn) { handle(c) })
	_, port, _ := net.SplitHostPort(o)
	const response = "HTTP/1.1 200 OK\r\nz-Last: zz\r\ncontent-length: 2\r\n\r\nok"
	request = "GET /p HTTP/1.1\r\nHost: localhost:" + port + "\r\nz: 1\r\nA:   2 \r\nUser-Agent: curl/8.0\r\n\r\n"
	handle = canned(t, len(request), response, got)

	p, addr := rawProxy(t)
	p.SetMITM(mc)
	roots := x509.NewCertPool()
	roots.AddCert(originCA)
	p.SetRoundTripper(&http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots}})

	tlsconn := throughMITM(t, dialProxy(t, addr), "localhost:"+port, ca)
	write(t, tlsconn, request)
	if r := waitBytes(t, got); r != request {
		t.Errorf("the origin received\n got %q\nwant %q", r, request)
	}
	if r := readFull(t, tlsconn, len(response)); r != response {
		t.Errorf("the client received\n got %q\nwant %q", r, response)
	}

	// The MITM'd connection keeps serving requests.
	write(t, tlsconn, request)
	waitBytes(t, got)
	readFull(t, tlsconn, len(response))
}

// mitmAuthority returns what a proxy needs to answer CONNECT with a connection
// of its own, and the certificate a client trusts for that.
func mitmAuthority(t *testing.T) (cfg *mitm.Config, ca *x509.Certificate) {
	t.Helper()
	ca, priv, err := mitm.NewAuthority("martian.proxy", "Martian Authority", time.Hour)
	if err != nil {
		t.Fatalf("mitm.NewAuthority(): %v", err)
	}
	cfg, err = mitm.NewConfig(ca, priv)
	if err != nil {
		t.Fatalf("mitm.NewConfig(): %v", err)
	}
	return cfg, ca
}

// throughMITM asks for a connection to addr on conn, the proxy's side of a
// client connection, and returns conn as a TLS connection with the proxy.
func throughMITM(t *testing.T, conn net.Conn, addr string, ca *x509.Certificate) *tls.Conn {
	t.Helper()
	write(t, conn, "CONNECT "+addr+" HTTP/1.1\r\nHost: "+addr+"\r\n\r\n")
	if head := readHead(t, conn); !strings.HasPrefix(head, "HTTP/1.1 200") {
		t.Fatalf("the client received %q", head)
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	tlsconn := tls.Client(conn, &tls.Config{ServerName: "localhost", RootCAs: roots})
	if err := tlsconn.Handshake(); err != nil {
		t.Fatalf("tls handshake: %v", err)
	}
	return tlsconn
}

// mitmWire sends one request through a MITM'd connection, in front of a TLS
// origin that answers with response. It returns the address of the origin,
// what the origin received and what the client received. ORIGIN stands for the
// address of the origin; sent is what the origin is to receive, request by
// default.
//
// Inside such a connection the request is written the way a client writes one
// to an origin server, with a path for a target, and it goes to its Host field.
func mitmWire(t *testing.T, request, response string) (o, toOrigin, toClient string) {
	t.Helper()
	return mitmWireSent(t, request, request, response)
}

func mitmWireSent(t *testing.T, request, sent, response string) (o, toOrigin, toClient string) {
	t.Helper()
	p, addr := rawProxy(t)
	return mitmSent(t, p, addr, request, sent, response)
}

// mitmSent is mitmWireSent for the proxy p, at addr, with whatever the test
// set up on it.
func mitmSent(t *testing.T, p *Proxy, addr, request, sent, response string) (o, toOrigin, toClient string) {
	t.Helper()
	if *withHandler {
		t.Skip("skipping in handler mode")
	}
	mc, ca := mitmAuthority(t)
	originCA, originPriv, err := mitm.NewAuthority("localhost", "Origin", time.Hour)
	if err != nil {
		t.Fatalf("mitm.NewAuthority(): %v", err)
	}
	originCfg, err := mitm.NewConfig(originCA, originPriv)
	if err != nil {
		t.Fatalf("mitm.NewConfig(): %v", err)
	}

	got := make(chan []byte, 4)
	var handle func(net.Conn)
	var port string
	o = tlsOrigin(t, originCfg, func(c net.Conn) { handle(c) })
	_, port, _ = net.SplitHostPort(o)
	o = "localhost:" + port
	handle = canned(t, len(strings.ReplaceAll(sent, "ORIGIN", o)), response, got)

	p.SetMITM(mc)
	roots := x509.NewCertPool()
	roots.AddCert(originCA)
	p.SetRoundTripper(&http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots}})

	tlsconn := throughMITM(t, dialProxy(t, addr), o, ca)
	write(t, tlsconn, strings.ReplaceAll(request, "ORIGIN", o))
	return o, waitBytes(t, got), readFull(t, tlsconn, len(response))
}

// Inside a MITM'd connection a request whose first line is not a request line
// is passed on with its head as it was, to the port the head names.
func TestRawHTTPMITMMalformedRequestLine(t *testing.T) {
	if *withHandler {
		t.Skip("skipping in handler mode")
	}
	mc, ca := mitmAuthority(t)
	originCA, originPriv, err := mitm.NewAuthority("localhost", "Origin", time.Hour)
	if err != nil {
		t.Fatalf("mitm.NewAuthority(): %v", err)
	}
	originCfg, err := mitm.NewConfig(originCA, originPriv)
	if err != nil {
		t.Fatalf("mitm.NewConfig(): %v", err)
	}

	const response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
	got := make(chan []byte, 1)
	var o, request string
	var handle func(net.Conn)
	o = tlsOrigin(t, originCfg, func(c net.Conn) { handle(c) })
	_, port, _ := net.SplitHostPort(o)
	request = "GET  / HTTP/1.1\r\nHost: localhost:" + port + "\r\nX-A: 1\r\n\r\n"
	handle = canned(t, len(request), response, got)

	p, addr := rawProxy(t)
	p.SetMITM(mc)
	roots := x509.NewCertPool()
	roots.AddCert(originCA)
	p.SetRoundTripper(&http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots}})

	tlsconn := throughMITM(t, dialProxy(t, addr), "localhost:"+port, ca)
	write(t, tlsconn, request)
	if r := waitBytes(t, got); r != request {
		t.Errorf("the origin received\n got %q\nwant %q", r, request)
	}
	if r := readFull(t, tlsconn, len(response)); r != response {
		t.Errorf("the client received\n got %q\nwant %q", r, response)
	}
}

type countingBody struct {
	io.ReadWriteCloser
	closes *int32
}

func (b *countingBody) Close() error {
	atomic.AddInt32(b.closes, 1)
	return b.ReadWriteCloser.Close()
}

func TestRawHTTPUpgrade(t *testing.T) {
	const switching = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: echo\r\nConnection: Upgrade\r\n\r\n"
	got := make(chan []byte, 1)
	o, setHandler := pendingOrigin(t)
	request := "GET /up HTTP/1.1\r\nHost: " + o + "\r\nConnection: keep-alive, Upgrade\r\nUpgrade: echo\r\n\r\n"
	setHandler(func(conn net.Conn) {
		b := make([]byte, len(request))
		if _, err := io.ReadFull(conn, b); err != nil {
			return
		}
		got <- b
		io.WriteString(conn, switching)
		io.Copy(conn, conn)
	})

	var closes int32
	p, addr := rawProxy(t)
	tm := martiantest.NewModifier()
	tm.ResponseFunc(func(res *http.Response) {
		if b, ok := res.Body.(io.ReadWriteCloser); ok {
			res.Body = &countingBody{ReadWriteCloser: b, closes: &closes}
		}
	})
	p.SetResponseModifier(tm)

	conn := dialProxy(t, addr)
	// Bytes that follow the request right away are not lost.
	early := "sent before the switch\x00\xff"
	write(t, conn, toProxy(request, o)+early)
	if r := waitBytes(t, got); r != request {
		t.Errorf("the origin received %q", r)
	}
	if r := readFull(t, conn, len(switching)+len(early)); r != switching+early {
		t.Errorf("the client received %q", r)
	}
	write(t, conn, "after the switch")
	if r := readFull(t, conn, len("after the switch")); r != "after the switch" {
		t.Errorf("the client received %q", r)
	}

	conn.Close()
	for i := 0; i < 100 && atomic.LoadInt32(&closes) == 0; i++ {
		time.Sleep(10 * time.Millisecond)
	}
	if n := atomic.LoadInt32(&closes); n != 1 {
		t.Errorf("the switched connection was closed %d times, want once", n)
	}
}

func TestRawHTTPUpstreamProxy(t *testing.T) {
	got := make(chan []byte, 1)
	o, setHandler := pendingOrigin(t)
	// The upstream proxy is whatever takes absolute-form requests.
	setHandler(func(conn net.Conn) {
		buf := make([]byte, 4096)
		n, _ := conn.Read(buf)
		got <- buf[:n]
		io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
	})

	p, addr := rawProxy(t)
	p.SetUpstreamProxy(&url.URL{Scheme: "http", Host: o})
	conn := dialProxy(t, addr)
	write(t, conn, "GET http://example.test/via-proxy HTTP/1.1\r\nHost: example.test\r\nX-A: 1\r\n\r\n")
	if r := waitBytes(t, got); string(r) != "GET http://example.test/via-proxy HTTP/1.1\r\nHost: example.test\r\nX-A: 1\r\n\r\n" {
		t.Errorf("the upstream proxy received %q", r)
	}
	if head := readHead(t, conn); !strings.HasPrefix(head, "HTTP/1.1 200") {
		t.Errorf("the client received %q", head)
	}
}

// The read timeout of a keep-alive connection is kept, although its reads
// are polled.
func TestRawHTTPReadHeaderTimeout(t *testing.T) {
	const response = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"
	got := make(chan []byte, 1)
	o, setHandler := pendingOrigin(t)
	request := "GET / HTTP/1.1\r\nHost: " + o + "\r\n\r\n"
	setHandler(canned(t, len(request), response, got))

	p, addr := rawProxy(t)
	p.ReadHeaderTimeout = 300 * time.Millisecond
	conn := dialProxy(t, addr)
	write(t, conn, toProxy(request, o))
	readFull(t, conn, len(response))
	if all := readToEnd(t, conn); all != "" {
		t.Errorf("the client received %q", all)
	}
}

func TestRawHTTPCloseAfterReply(t *testing.T) {
	const response = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"
	got := make(chan []byte, 1)
	o, setHandler := pendingOrigin(t)
	request := "GET / HTTP/1.1\r\nHost: " + o + "\r\n\r\n"
	setHandler(canned(t, len(request), response, got))

	p, addr := rawProxy(t)
	p.CloseAfterReply = true
	conn := dialProxy(t, addr)
	write(t, conn, toProxy(request, o))
	if all := readToEnd(t, conn); all != response {
		t.Errorf("the client received %q, want %q and the end of the connection", all, response)
	}
}

// Without RawHTTP nothing changes: the proxy goes on parsing with net/http.
func TestRawHTTPOffByDefault(t *testing.T) {
	const response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
	got := make(chan []byte, 4)
	var o string
	var handle func(net.Conn)
	o = origin(t, func(c net.Conn) { handle(c) })
	request := "GET / HTTP/1.1\r\nHost: " + o + "\r\nzz: 1\r\nAA:   2  \r\n\r\n"
	handle = canned(t, len(request), response, got)

	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen(): %v", err)
	}
	p := NewProxy()
	go p.Serve(l)
	t.Cleanup(func() {
		l.Close()
		p.Close()
	})

	conn := dialProxy(t, l.Addr().String())
	write(t, conn, request)
	if r := waitBytes(t, got); r == request {
		t.Error("the request reached the origin unchanged without RawHTTP")
	}
	readFull(t, conn, len(response))
}

// readAndPutBack is what body-decoding modifiers do with a body: read it and
// put what was read back.
func readAndPutBack(r io.Reader) io.ReadCloser {
	_, body := putBack(r)
	return body
}

// A modifier that changes the framing of a body and leaves its content alone
// gets a message whose body is written the way its head says. The connection
// stays in step for the request that follows.
func TestRawHTTPModifierChangesFraming(t *testing.T) {
	const first = "HTTP/1.1 200 OK\r\nID: 1\r\nContent-Length: 5\r\n\r\nhello"
	// A framing header the response did not have is written where net/http
	// writes it: before the other fields.
	const firstChunked = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nID: 1\r\n\r\n5\r\nhello\r\n0\r\n\r\n"
	const firstRelength = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nID: 1\r\n\r\nhello"
	const second = "HTTP/1.1 200 OK\r\nID: 2\r\nContent-Length: 2\r\n\r\nok"
	const next = "GET /next HTTP/1.1\r\nHost: ORIGIN\r\n\r\n"
	const post = "POST / HTTP/1.1\r\nHost: ORIGIN\r\nContent-Length: 5\r\n\r\nhello"
	const postChunked = "POST / HTTP/1.1\r\nHost: ORIGIN\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n"

	toChunked := func(req *http.Request, res *http.Response) {
		if req != nil {
			req.ContentLength, req.TransferEncoding = -1, []string{"chunked"}
		} else {
			res.ContentLength, res.TransferEncoding = -1, []string{"chunked"}
		}
	}
	toLength := func(req *http.Request, res *http.Response) {
		if req != nil {
			req.ContentLength, req.TransferEncoding = 5, nil
		} else {
			res.ContentLength, res.TransferEncoding = 5, nil
		}
	}
	// onRequest and onResponse keep a change to one side of the exchange.
	onRequest := func(change func(*http.Request, *http.Response)) func(*http.Request, *http.Response) {
		return func(req *http.Request, res *http.Response) {
			// Only the first exchange of the connection is changed.
			if res == nil && req.URL.Path == "/" {
				change(req, nil)
			}
		}
	}
	onResponse := func(change func(*http.Request, *http.Response)) func(*http.Request, *http.Response) {
		return func(req *http.Request, res *http.Response) {
			if req == nil && res.Header.Get("ID") == "1" {
				change(nil, res)
			}
		}
	}
	// readFirst has the modifier read the body before it changes the framing.
	readFirst := func(change func(*http.Request, *http.Response)) func(*http.Request, *http.Response) {
		return func(req *http.Request, res *http.Response) {
			if req != nil {
				req.Body = readAndPutBack(req.Body)
			} else {
				res.Body = readAndPutBack(res.Body)
			}
			change(req, res)
		}
	}

	cases := []struct {
		name     string
		request  string
		response string
		modify   func(req *http.Request, res *http.Response)
		sent     string
		replied  string
	}{
		{"request sent chunked", post, first, onRequest(readFirst(toChunked)), postChunked, first},
		{"request sent with a content length", postChunked, first, onRequest(readFirst(toLength)), post, first},
		{"request framing changed without reading the body", post, first, onRequest(toChunked), postChunked, first},
		{"response sent chunked", post, first, onResponse(readFirst(toChunked)), post, firstChunked},
		{"response sent with a content length", post, firstChunked, onResponse(readFirst(toLength)), post, firstRelength},
		{"response framing changed without reading the body", post, first, onResponse(toChunked), post, firstChunked},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := make(chan string, 4)
			o, setHandler := pendingOrigin(t)
			sent := strings.ReplaceAll(tc.request, "ORIGIN", o)
			want := []string{
				strings.ReplaceAll(tc.sent, "ORIGIN", o),
				strings.ReplaceAll(next, "ORIGIN", o),
			}
			// The origin answers two requests in a row on one connection. It
			// reads each of them as long as it should be.
			setHandler(func(conn net.Conn) {
				conn.SetDeadline(time.Now().Add(rawTestTimeout))
				for i, w := range want {
					b := make([]byte, len(w))
					if _, err := io.ReadFull(conn, b); err != nil {
						return
					}
					got <- string(b)
					if i == 0 {
						io.WriteString(conn, tc.response)
					} else {
						io.WriteString(conn, second)
					}
				}
				// Keep the connection until the proxy is done with it.
				b := make([]byte, 1)
				conn.Read(b)
			})

			p, addr := rawProxy(t)
			tm := martiantest.NewModifier()
			tm.RequestFunc(func(req *http.Request) { tc.modify(req, nil) })
			tm.ResponseFunc(func(res *http.Response) { tc.modify(nil, res) })
			p.SetRequestModifier(tm)
			p.SetResponseModifier(tm)

			conn := dialProxy(t, addr)
			write(t, conn, toProxy(sent, o))
			if r := readFull(t, conn, len(tc.replied)); r != tc.replied {
				t.Errorf("the client received\n got %q\nwant %q", r, tc.replied)
			}
			write(t, conn, toProxy(want[1], o))
			if r := readFull(t, conn, len(second)); r != second {
				t.Errorf("the client received for the second request\n got %q\nwant %q", r, second)
			}
			for _, w := range want {
				select {
				case r := <-got:
					if r != w {
						t.Errorf("the origin received\n got %q\nwant %q", r, w)
					}
				case <-time.After(rawTestTimeout):
					t.Fatalf("the origin did not receive %q", w)
				}
			}
		})
	}
}
