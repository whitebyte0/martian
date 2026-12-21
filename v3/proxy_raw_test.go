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
	"bytes"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

const rawTestTimeout = 10 * time.Second

// rawProxy starts a proxy with RawHTTP set and returns it and its address.
func rawProxy(t *testing.T) (*Proxy, string) {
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
	t.Cleanup(func() {
		l.Close()
		p.Close()
	})
	return p, l.Addr().String()
}

// origin starts an origin server that speaks raw TCP and returns its address.
func origin(t *testing.T, handle func(net.Conn)) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen(): %v", err)
	}
	go func() {
		for {
			conn, err := l.Accept()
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

// canned returns an origin handler that reads requests of length bytes, each
// in full, reports them on got and answers each with response.
func canned(t *testing.T, length int, response string, got chan<- []byte) func(net.Conn) {
	return func(conn net.Conn) {
		for {
			b := make([]byte, length)
			if _, err := io.ReadFull(conn, b); err != nil {
				return
			}
			got <- b
			if _, err := io.WriteString(conn, response); err != nil {
				return
			}
		}
	}
}

func dialProxy(t *testing.T, addr string) net.Conn {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, rawTestTimeout)
	if err != nil {
		t.Fatalf("net.Dial(): %v", err)
	}
	conn.SetDeadline(time.Now().Add(rawTestTimeout))
	t.Cleanup(func() { conn.Close() })
	return conn
}

func write(t *testing.T, conn net.Conn, s string) {
	t.Helper()
	if _, err := io.WriteString(conn, s); err != nil {
		t.Fatalf("write: %v", err)
	}
}

// readFull reads exactly n bytes; it fails the test if the stream ends before.
func readFull(t *testing.T, conn net.Conn, n int) string {
	t.Helper()
	b := make([]byte, n)
	if _, err := io.ReadFull(conn, b); err != nil {
		t.Fatalf("read %d bytes: %v", n, err)
	}
	return string(b)
}

// readHead reads a response head, up to and including its empty line.
func readHead(t *testing.T, conn net.Conn) string {
	t.Helper()
	var head []byte
	for !bytes.HasSuffix(head, []byte("\r\n\r\n")) && !bytes.HasSuffix(head, []byte("\n\n")) {
		b := make([]byte, 1)
		if _, err := io.ReadFull(conn, b); err != nil {
			t.Fatalf("read head: %v", err)
		}
		head = append(head, b...)
	}
	return string(head)
}

func waitBytes(t *testing.T, got <-chan []byte) string {
	t.Helper()
	select {
	case b := <-got:
		return string(b)
	case <-time.After(rawTestTimeout):
		t.Fatal("the origin did not receive the request")
		return ""
	}
}

// wire sends one request through the proxy at addr, in front of a fresh
// origin that answers with response. It returns the address of the origin,
// what the origin received and what the client received.
func wire(t *testing.T, addr, request, response string) (o, toOrigin, toClient string) {
	t.Helper()
	return wireSent(t, addr, request, request, response)
}

// wireSent is wire for a request the proxy does not write as it read it:
// sent is what the origin is to receive.
//
// The client writes request the way one writes a request to a proxy: see
// toProxy. ORIGIN stands for the address of the origin.
func wireSent(t *testing.T, addr, request, sent, response string) (o, toOrigin, toClient string) {
	t.Helper()
	got := make(chan []byte, 4)
	var handle func(net.Conn)
	o = origin(t, func(c net.Conn) { handle(c) })
	handle = canned(t, len(strings.ReplaceAll(sent, "ORIGIN", o)), response, got)

	conn := dialProxy(t, addr)
	write(t, conn, toProxy(strings.ReplaceAll(request, "ORIGIN", o), o))
	return o, waitBytes(t, got), readFull(t, conn, len(response))
}

// toProxy is request as a client writes it to the proxy. A request that comes
// to the proxy directly says where it goes in its request line, with an
// absolute URL: a target that is a path is written with the URL of o in front
// of it. Nothing else of the request differs. The origin is to receive the
// request as it was.
func toProxy(request, o string) string {
	line, rest := request, ""
	if i := strings.IndexAny(request, "\r\n"); i >= 0 {
		line, rest = request[:i], request[i:]
	}
	first := strings.Index(line, " ")
	last := strings.LastIndex(line, " ")
	if first < 0 || last <= first || !strings.HasPrefix(line[first+1:last], "/") {
		return request
	}
	return line[:first+1] + "http://" + o + line[first+1:] + rest
}

// roundtrip wires one request through a fresh proxy and a fresh origin.
func roundtrip(t *testing.T, request, response string) (o, toOrigin, toClient string) {
	t.Helper()
	_, addr := rawProxy(t)
	return wire(t, addr, request, response)
}

func TestRawHTTPRequestsAsIs(t *testing.T) {
	const response = "HTTP/1.1 200 OK\r\nz-Last: zz\r\nX-First:   aa \r\ncontent-length: 2\r\n\r\nok"
	// The request line of an absolute-form request is written in origin-form,
	// as a client writes it to an origin server. That is the one request the
	// origin does not receive as it was read.
	sentAs := map[string]string{
		"absolute-form": "GET /abs?q=1 HTTP/1.1\r\nHost: other.example\r\nX: y\r\n\r\n",
	}
	requests := []struct{ name, request string }{
		{"header order, case and spacing", "GET /p?q=1 HTTP/1.1\r\nHost: ORIGIN\r\nz-Last: zz\r\nX-First: aa\r\nAccept-Encoding: gzip\r\nUser-Agent: curl/8.0\r\n\r\n"},
		{"bare lf", "POST /p HTTP/1.1\nHost: ORIGIN\nContent-Length: 5\nX: y\n\nhello"},
		{"mixed line endings", "GET / HTTP/1.1\r\nHost: ORIGIN\nX-A: 1\r\nX-B: 2\n\r\n"},
		{"http/1.0", "GET / HTTP/1.0\r\nHost: ORIGIN\r\n\r\n"},
		{"http/1.0 keep-alive with body", "POST / HTTP/1.0\r\nHost: ORIGIN\r\nConnection: keep-alive\r\nContent-Length: 3\r\n\r\nabc"},
		{"absolute-form", "GET http://ORIGIN/abs?q=1 HTTP/1.1\r\nHost: other.example\r\nX: y\r\n\r\n"},
		{"lowercase method", "get / HTTP/1.1\r\nHost: ORIGIN\r\n\r\n"},
		{"obs-fold", "GET / HTTP/1.1\r\nHost: ORIGIN\r\nX-Long: p1\r\n  p2\r\n\t p3\r\nX-After: y\r\n\r\n"},
		{"line without colon", "GET / HTTP/1.1\r\nHost: ORIGIN\r\nno colon here\r\nX-After: y\r\n\r\n"},
		{"space and tab before colon", "GET / HTTP/1.1\r\nHost: ORIGIN\r\nX-Space : v\r\nX-Tab\t: w\r\n\r\n"},
		{"nul and high bytes", "GET / HTTP/1.1\r\nHost: ORIGIN\r\nX-Nul: a\x00b\x01\x7f\xff\r\n\r\n"},
		{"empty header name", "GET / HTTP/1.1\r\nHost: ORIGIN\r\n: v\r\n\r\n"},
		{"repeated headers", "GET / HTTP/1.1\r\nHost: ORIGIN\r\nX-A: 1\r\nX-B: 2\r\nX-A: 3\r\nx-a: 4\r\n\r\n"},
		{"repeated host", "GET / HTTP/1.1\r\nHost: ORIGIN\r\nHost: ORIGIN\r\n\r\n"},
		{"content-length with leading zero", "POST / HTTP/1.1\r\nHost: ORIGIN\r\nContent-Length: 05\r\n\r\nhello"},
		{"content-length with trailing space", "POST / HTTP/1.1\r\nHost: ORIGIN\r\nContent-Length: 5 \r\n\r\nhello"},
		{"content-length list", "POST / HTTP/1.1\r\nHost: ORIGIN\r\nContent-Length: 5, 5\r\n\r\nhello"},
		{"content-length with plus sign", "POST / HTTP/1.1\r\nHost: ORIGIN\r\nContent-Length: +5\r\n\r\nhello"},
		{"conflicting content-length", "POST / HTTP/1.1\r\nHost: ORIGIN\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\nhello"},
		{"cl.te", "POST / HTTP/1.1\r\nHost: ORIGIN\r\nContent-Length: 6\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\nSMUG"},
		{"te.cl", "POST / HTTP/1.1\r\nHost: ORIGIN\r\nTransfer-Encoding: chunked\r\nContent-Length: 4\r\n\r\ne\r\nGPOST / HTTP/1.1\r\n0\r\n\r\n"},
		{"te.te", "POST / HTTP/1.1\r\nHost: ORIGIN\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: identity\r\n\r\n0\r\n\r\n"},
		{"transfer-encoding with extension", "POST / HTTP/1.1\r\nHost: ORIGIN\r\nTransfer-Encoding: chunked;ext=\"a=b\"\r\n\r\n5\r\nhello\r\n0\r\n\r\n"},
		{"transfer-encoding list", "POST / HTTP/1.1\r\nHost: ORIGIN\r\nTransfer-Encoding: identity, chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n"},
		{"transfer-encoding identity", "POST / HTTP/1.1\r\nHost: ORIGIN\r\nTransfer-Encoding: identity\r\nContent-Length: 5\r\n\r\nhello"},
		{"folded transfer-encoding", "POST / HTTP/1.1\r\nHost: ORIGIN\r\nTransfer-Encoding: \r\n chunked\r\n\r\n0\r\n\r\n"},
		{"chunked with extension and trailer", "POST / HTTP/1.1\r\nHost: ORIGIN\r\nTransfer-Encoding: chunked\r\nTrailer: x-check\r\n\r\n5;ext=1\r\nhello\r\n0\r\nx-check: yes\r\n\r\n"},
		{"chunked with bare lf", "POST / HTTP/1.1\r\nHost: ORIGIN\r\nTransfer-Encoding: chunked\r\n\r\n5\nhello\n0\n\n"},
		{"http/1.0 chunked", "POST / HTTP/1.0\r\nHost: ORIGIN\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\nhello"},
	}
	for _, tc := range requests {
		t.Run(tc.name, func(t *testing.T) {
			sent := tc.request
			if s, ok := sentAs[tc.name]; ok {
				sent = s
			}
			_, addr := rawProxy(t)
			o, toOrigin, toClient := wireSent(t, addr, tc.request, sent, response)
			if want := strings.ReplaceAll(sent, "ORIGIN", o); toOrigin != want {
				t.Errorf("the origin received\n got %q\nwant %q", toOrigin, want)
			}
			if toClient != response {
				t.Errorf("the client received\n got %q\nwant %q", toClient, response)
			}
		})
	}

	// A request with an asterisk for a target is one a client writes to an
	// origin server: inside a tunnel it is passed on as it was read.
	t.Run("asterisk-form", func(t *testing.T) {
		const request = "OPTIONS * HTTP/1.1\r\nHost: ORIGIN\r\n\r\n"
		o, toOrigin, toClient := mitmWire(t, request, response)
		if want := strings.ReplaceAll(request, "ORIGIN", o); toOrigin != want {
			t.Errorf("the origin received\n got %q\nwant %q", toOrigin, want)
		}
		if toClient != response {
			t.Errorf("the client received\n got %q\nwant %q", toClient, response)
		}
	})
}

func TestRawHTTPResponsesAsIs(t *testing.T) {
	const request = "GET / HTTP/1.1\r\nHost: ORIGIN\r\nX-A: 1\r\n\r\n"
	responses := []struct{ name, response string }{
		{"header order, case and spacing", "HTTP/1.1 200 OK\r\nz-Last: zz\r\nX-First:   aa \r\ncontent-length: 2\r\n\r\nok"},
		{"bare lf", "HTTP/1.1 200 OK\nX-A: 1\nContent-Length: 2\n\nok"},
		{"no reason phrase", "HTTP/1.1 200\r\nContent-Length: 2\r\n\r\nok"},
		{"double space", "HTTP/1.1  200 OK\r\nContent-Length: 2\r\n\r\nok"},
		{"obs-fold", "HTTP/1.1 200 OK\r\nX-Long: p1\r\n  p2\r\nContent-Length: 2\r\n\r\nok"},
		{"line without colon", "HTTP/1.1 200 OK\r\nno colon here\r\nContent-Length: 2\r\n\r\nok"},
		{"space before colon", "HTTP/1.1 200 OK\r\nX-Space : v\r\nContent-Length: 2\r\n\r\nok"},
		{"nul and high bytes", "HTTP/1.1 200 OK\r\nX-Nul: a\x00b\x01\x7f\xff\r\nContent-Length: 2\r\n\r\nok"},
		{"content-length with leading zero", "HTTP/1.1 200 OK\r\nContent-Length: 02\r\n\r\nok"},
		{"chunked with extension and trailer", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTrailer: x-check\r\n\r\n2\r\nok\r\n0\r\nx-check: yes\r\n\r\n"},
		{"chunked with bare lf", "HTTP/1.1 200 OK\nTransfer-Encoding: chunked\n\n2\nok\n0\n\n"},
		{"informational responses", "HTTP/1.1 100 Continue\r\nX-Keep: 1\r\n\r\nHTTP/1.1 103 Early Hints\r\nLink: </s.css>; rel=preload\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"},
		{"head with content-length", "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nX: y\r\n\r\n"},
	}
	for _, tc := range responses {
		t.Run(tc.name, func(t *testing.T) {
			req := request
			if strings.HasPrefix(tc.response, "HTTP/1.1 200 OK\r\nContent-Length: 5") {
				req = strings.Replace(req, "GET /", "HEAD /", 1)
			}
			o, toOrigin, toClient := roundtrip(t, req, tc.response)
			if want := strings.ReplaceAll(req, "ORIGIN", o); toOrigin != want {
				t.Errorf("the origin received\n got %q\nwant %q", toOrigin, want)
			}
			if toClient != tc.response {
				t.Errorf("the client received\n got %q\nwant %q", toClient, tc.response)
			}
		})
	}
}

// Responses whose end can only be told from the connection closing, or not
// at all, are passed on until the origin closes the connection.
func TestRawHTTPResponsesUntilClose(t *testing.T) {
	const request = "GET / HTTP/1.1\r\nHost: ORIGIN\r\n\r\n"
	responses := []struct{ name, response string }{
		{"no content-length", "HTTP/1.1 200 OK\r\nX-A: 1\r\n\r\nok"},
		{"http/1.0 no content-length", "HTTP/1.0 200 OK\r\nX-A: 1\r\n\r\nok"},
		{"conflicting content-length", "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\nhello"},
		{"transfer-encoding identity", "HTTP/1.1 200 OK\r\nTransfer-Encoding: identity\r\nContent-Length: 5\r\n\r\nhello"},
		{"not a status line", "HELLO\r\nX-A: 1\r\n\r\nok"},
	}
	for _, tc := range responses {
		t.Run(tc.name, func(t *testing.T) {
			got := make(chan []byte, 1)
			var o string
			o = origin(t, func(conn net.Conn) {
				b := make([]byte, len(strings.ReplaceAll(request, "ORIGIN", o)))
				io.ReadFull(conn, b)
				got <- b
				io.WriteString(conn, tc.response)
			})

			_, addr := rawProxy(t)
			conn := dialProxy(t, addr)
			write(t, conn, toProxy(strings.ReplaceAll(request, "ORIGIN", o), o))
			if r := waitBytes(t, got); r != strings.ReplaceAll(request, "ORIGIN", o) {
				t.Errorf("the origin received %q", r)
			}
			all, err := io.ReadAll(conn)
			if err != nil || string(all) != tc.response {
				t.Errorf("the client received %q, %v; want %q and EOF", all, err, tc.response)
			}
		})
	}
}

// A response the origin cuts off is passed on as far as it came, and the
// client's connection ends with it: a client waiting for the rest of the
// body would otherwise wait for good.
func TestRawHTTPCutResponseEndsTheConnection(t *testing.T) {
	const request = "GET / HTTP/1.1\r\nHost: ORIGIN\r\n\r\n"
	responses := []struct{ name, response string }{
		{"a length that is not reached", "HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nHel"},
		{"chunks that are cut short", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nHel"},
		{"a chunk without its end", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nHello"},
		{"a trailer that is cut short", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nHello\r\n0\r\nX-A: 1"},
		{"a broken chunk size", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nHello\r\nzz\r\nrest"},
	}
	for _, tc := range responses {
		t.Run(tc.name, func(t *testing.T) {
			got := make(chan []byte, 1)
			var o string
			o = origin(t, func(conn net.Conn) {
				b := make([]byte, len(strings.ReplaceAll(request, "ORIGIN", o)))
				io.ReadFull(conn, b)
				got <- b
				io.WriteString(conn, tc.response)
			})

			_, addr := rawProxy(t)
			conn := dialProxy(t, addr)
			write(t, conn, toProxy(strings.ReplaceAll(request, "ORIGIN", o), o))
			if r := waitBytes(t, got); r != strings.ReplaceAll(request, "ORIGIN", o) {
				t.Errorf("the origin received %q", r)
			}
			all, err := io.ReadAll(conn)
			if err != nil || string(all) != tc.response {
				t.Errorf("the client received %q, %v; want %q and EOF", all, err, tc.response)
			}
		})
	}
}
