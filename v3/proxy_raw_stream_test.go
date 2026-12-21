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
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

// collect reads chunks from got until n bytes came together.

// pendingOrigin starts an origin whose handler is set once the origin address
// is known. It returns the address and a function to set the handler with.
func pendingOrigin(t *testing.T) (string, func(func(net.Conn))) {
	t.Helper()
	var handle func(net.Conn)
	o := origin(t, func(c net.Conn) {
		if handle != nil {
			handle(c)
		}
	})
	return o, func(h func(net.Conn)) { handle = h }
}

func collect(t *testing.T, got <-chan string, n int) string {
	t.Helper()
	var b strings.Builder
	for b.Len() < n {
		select {
		case s := <-got:
			b.WriteString(s)
		case <-time.After(rawTestTimeout):
			t.Fatalf("received %d of %d bytes: %q", b.Len(), n, b.String())
		}
	}
	return b.String()
}

func readToEnd(t *testing.T, conn net.Conn) string {
	t.Helper()
	all, err := io.ReadAll(conn)
	if err != nil {
		t.Fatalf("read to end: %v", err)
	}
	return string(all)
}

// relayed is an origin that reports everything it reads, as it reads it, in
// pieces, and answers the first request with response.
func relayed(t *testing.T, response string, got chan<- string) func(net.Conn) {
	t.Helper()
	return func(conn net.Conn) {
		answered := false
		buf := make([]byte, 4096)
		for {
			n, err := conn.Read(buf)
			if n > 0 {
				got <- string(buf[:n])
				if !answered {
					answered = true
					io.WriteString(conn, response)
				}
			}
			if err != nil {
				return
			}
		}
	}
}

func TestRawHTTPSmuggledStream(t *testing.T) {
	responses := []string{
		"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nID: 1\r\n\r\nok",
		"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nID: 2\r\n\r\nok",
	}
	got := make(chan []byte, 1)
	conns := make(chan net.Conn, 4)

	var o, wire string
	o = origin(t, func(conn net.Conn) {
		conns <- conn
		b := make([]byte, len(wire))
		if _, err := io.ReadFull(conn, b); err != nil {
			return
		}
		got <- b
		io.WriteString(conn, responses[0]+responses[1])
		io.Copy(io.Discard, conn)
	})
	// The second request sits in the body of the first one.
	wire = "POST / HTTP/1.1\r\nHost: " + o + "\r\nContent-Length: 6\r\nTransfer-Encoding: chunked\r\n\r\n" +
		"0\r\n\r\nGET /smuggled HTTP/1.1\r\nHost: " + o + "\r\nX-Smuggled: 1\r\n\r\n"

	_, addr := rawProxy(t)
	conn := dialProxy(t, addr)
	write(t, conn, toProxy(wire, o))
	if r := waitBytes(t, got); r != wire {
		t.Errorf("the origin received\n got %q\nwant %q", r, wire)
	}
	for _, want := range responses {
		if r := readFull(t, conn, len(want)); r != want {
			t.Errorf("the client received %q, want %q", r, want)
		}
	}

	// Both requests went out on the same connection to the origin.
	select {
	case <-conns:
	default:
		t.Error("the origin saw no connection")
	}
	select {
	case <-conns:
		t.Error("the smuggled request went out on a second connection")
	case <-time.After(200 * time.Millisecond):
	}
}

// A response the origin sends that nobody asked for is kept for the request
// the client sends next, which is what a desynced backend looks like.
func TestRawHTTPStaleResponseGoesToNextRequest(t *testing.T) {
	var o, req1, req2 string
	resp := []string{
		"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nID: 1\r\n\r\nok",
		"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nID: 2\r\n\r\nok",
	}
	got := make(chan []byte, 2)
	o = origin(t, func(conn net.Conn) {
		for _, req := range []string{req1, req2} {
			b := make([]byte, len(req))
			if _, err := io.ReadFull(conn, b); err != nil {
				return
			}
			got <- b
			if req == req1 {
				io.WriteString(conn, resp[0]+resp[1])
			}
		}
		io.Copy(io.Discard, conn)
	})
	req1 = "POST / HTTP/1.1\r\nHost: " + o + "\r\nContent-Length: 4\r\n\r\naaaa"
	req2 = "GET /next HTTP/1.1\r\nHost: " + o + "\r\n\r\n"

	_, addr := rawProxy(t)
	conn := dialProxy(t, addr)
	write(t, conn, toProxy(req1, o))
	if r := waitBytes(t, got); r != req1 {
		t.Errorf("the origin received %q", r)
	}
	if r := readFull(t, conn, len(resp[0])); r != resp[0] {
		t.Errorf("the client received %q", r)
	}

	write(t, conn, toProxy(req2, o))
	if r := waitBytes(t, got); r != req2 {
		t.Errorf("the origin received %q", r)
	}
	if r := readFull(t, conn, len(resp[1])); r != resp[1] {
		t.Errorf("the request got %q, want the stale %q", r, resp[1])
	}
}

func TestRawHTTPKeepAlive(t *testing.T) {
	const response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
	got := make(chan []byte, 4)
	conns := make(chan net.Conn, 4)
	var o string
	var handle func(net.Conn)
	o = origin(t, func(c net.Conn) { conns <- c; handle(c) })
	requests := []string{
		"GET /1 HTTP/1.1\r\nHost: " + o + "\r\n\r\n",
		"GET /2 HTTP/1.1\r\nHost: " + o + "\r\n\r\n",
	}
	handle = canned(t, len(requests[0]), response, got)

	_, addr := rawProxy(t)
	conn := dialProxy(t, addr)
	for _, want := range requests {
		write(t, conn, toProxy(want, o))
		if r := waitBytes(t, got); r != want {
			t.Errorf("the origin received %q", r)
		}
		if r := readFull(t, conn, len(response)); r != response {
			t.Errorf("the client received %q", r)
		}
	}
	<-conns
	select {
	case <-conns:
		t.Error("the second request opened a new connection to the origin")
	case <-time.After(200 * time.Millisecond):
	}
}

func TestRawHTTPTargetChange(t *testing.T) {
	const response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
	gotA, gotB := make(chan []byte, 1), make(chan []byte, 1)
	var a, b string
	var handleA, handleB func(net.Conn)
	a = origin(t, func(c net.Conn) { handleA(c) })
	b = origin(t, func(c net.Conn) { handleB(c) })
	reqA := "GET /a HTTP/1.1\r\nHost: " + a + "\r\nX-A: 1\r\n\r\n"
	reqB := "GET /b HTTP/1.1\r\nHost: " + b + "\r\nX-B: 1\r\n\r\n"
	handleA, handleB = canned(t, len(reqA), response, gotA), canned(t, len(reqB), response, gotB)

	_, addr := rawProxy(t)
	conn := dialProxy(t, addr)
	write(t, conn, toProxy(reqA, a))
	if r := waitBytes(t, gotA); r != reqA {
		t.Errorf("origin A received %q", r)
	}
	readFull(t, conn, len(response))
	write(t, conn, toProxy(reqB, b))
	if r := waitBytes(t, gotB); r != reqB {
		t.Errorf("origin B received %q", r)
	}
	readFull(t, conn, len(response))
	select {
	case r := <-gotA:
		t.Errorf("origin A received a request meant for B: %q", r)
	case <-time.After(200 * time.Millisecond):
	}
}

// What a client sends after a request, and that does not start a request, is
// passed on untouched: a complete line at once, the rest of a line after the
// grace period.
func TestRawHTTPTrailingBytesRelayed(t *testing.T) {
	const response = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"
	got := make(chan string, 16)
	o := origin(t, relayed(t, response, got))

	_, addr := rawProxy(t)
	conn := dialProxy(t, addr)
	request := "GET / HTTP/1.1\r\nHost: " + o + "\r\n\r\n"
	write(t, conn, toProxy(request, o))
	if r := collect(t, got, len(request)); r != request {
		t.Errorf("the origin received %q", r)
	}
	readFull(t, conn, len(response))

	line := "SMUGGLED\r\nX: y\r\n\r\n"
	write(t, conn, line)
	if r := collect(t, got, len(line)); r != line {
		t.Errorf("the origin received %q, want %q", r, line)
	}

	write(t, conn, "ABC")
	if r := collect(t, got, 3); r != "ABC" {
		t.Errorf("the origin received %q", r)
	}
}

// A request body that cannot be parsed ends the parsing of the connection:
// everything that follows is passed on as it is.
func TestRawHTTPMalformedChunkRelayed(t *testing.T) {
	const response = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"
	got := make(chan string, 16)
	o := origin(t, relayed(t, response, got))

	_, addr := rawProxy(t)
	conn := dialProxy(t, addr)
	wire := "POST / HTTP/1.1\r\nHost: " + o + "\r\nTransfer-Encoding: chunked\r\n\r\n" +
		"zz\r\nhello=world\r\n\r\nGET /after HTTP/1.1\r\nHost: " + o + "\r\n\r\n"
	write(t, conn, toProxy(wire, o))
	if r := collect(t, got, len(wire)); r != wire {
		t.Errorf("the origin received\n got %q\nwant %q", r, wire)
	}
	if r := readFull(t, conn, len(response)); r != response {
		t.Errorf("the client received %q", r)
	}
	write(t, conn, "and more\r\n")
	if r := collect(t, got, len("and more\r\n")); r != "and more\r\n" {
		t.Errorf("the origin received %q", r)
	}
}

// A request whose first line is not a request line cannot be parsed, but it
// is still a request to the origin: it is sent as it is when its line names a
// URL.
func TestRawHTTPMalformedRequestLine(t *testing.T) {
	const response = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"
	got := make(chan string, 16)
	o := origin(t, relayed(t, response, got))

	_, addr := rawProxy(t)
	conn := dialProxy(t, addr)
	wire := "GET  http://" + o + "/ HTTP/1.1\r\nHost: " + o + "\r\nX-A: 1\r\n\r\n"
	write(t, conn, wire)
	if r := collect(t, got, len(wire)); r != wire {
		t.Errorf("the origin received\n got %q\nwant %q", r, wire)
	}
	if r := readFull(t, conn, len(response)); r != response {
		t.Errorf("the client received %q", r)
	}
	write(t, conn, "anything at all\r\n")
	if r := collect(t, got, len("anything at all\r\n")); r != "anything at all\r\n" {
		t.Errorf("the origin received %q", r)
	}
}

// At the start of a connection a request line is waited for like any other,
// however slowly the client sends it.
func TestRawHTTPSlowFirstLine(t *testing.T) {
	const response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
	got := make(chan []byte, 1)
	o, setHandler := pendingOrigin(t)
	want := "GET / HTTP/1.1\r\nHost: " + o + "\r\n\r\n"
	setHandler(canned(t, len(want), response, got))

	_, addr := rawProxy(t)
	conn := dialProxy(t, addr)
	request := toProxy(want, o)
	write(t, conn, request[:10])
	time.Sleep(3 * defaultRawGracePeriod)
	write(t, conn, request[10:])
	if r := waitBytes(t, got); r != want {
		t.Errorf("the origin received %q", r)
	}
	if r := readFull(t, conn, len(response)); r != response {
		t.Errorf("the client received %q", r)
	}
}

func TestRawHTTPContinue(t *testing.T) {
	got := make(chan []byte, 2)
	var o, head string
	o = origin(t, func(conn net.Conn) {
		b := make([]byte, len(head))
		if _, err := io.ReadFull(conn, b); err != nil {
			return
		}
		got <- b
		io.WriteString(conn, "HTTP/1.1 100 Continue\r\nX-Keep: 1\r\n\r\n")
		if _, err := io.ReadFull(conn, b[:5]); err != nil {
			return
		}
		got <- b[:5]
		io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
		io.Copy(io.Discard, conn)
	})
	head = "POST / HTTP/1.1\r\nHost: " + o + "\r\nExpect: 100-continue\r\nContent-Length: 5\r\n\r\n"

	_, addr := rawProxy(t)
	conn := dialProxy(t, addr)
	write(t, conn, toProxy(head, o))
	if r := waitBytes(t, got); r != head {
		t.Errorf("the origin received %q", r)
	}
	if r := readFull(t, conn, len("HTTP/1.1 100 Continue\r\nX-Keep: 1\r\n\r\n")); r != "HTTP/1.1 100 Continue\r\nX-Keep: 1\r\n\r\n" {
		t.Errorf("the client received %q", r)
	}
	write(t, conn, "hello")
	if r := waitBytes(t, got); r != "hello" {
		t.Errorf("the origin received %q", r)
	}
	if r := readFull(t, conn, len("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")); r != "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok" {
		t.Errorf("the client received %q", r)
	}
}

// An origin may answer before the request body is complete and hang up. The
// rest of the body is not sent, and the connection stays in step with the
// client: its next request is a request.
func TestRawHTTPEarlyResponse(t *testing.T) {
	const response = "HTTP/1.1 413 Payload Too Large\r\nContent-Length: 0\r\n\r\n"
	conns := make(chan net.Conn, 4)
	o := origin(t, func(conn net.Conn) {
		conns <- conn
		io.WriteString(conn, response)
		// Like a server that rejects an upload: it reads what is already on
		// its way for a moment, then closes the connection.
		conn.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
		io.Copy(io.Discard, conn)
	})

	_, addr := rawProxy(t)
	conn := dialProxy(t, addr)
	write(t, conn, toProxy("POST / HTTP/1.1\r\nHost: "+o+"\r\nContent-Length: 5\r\n\r\nabc", o))
	if r := readFull(t, conn, len(response)); r != response {
		t.Errorf("the client received %q", r)
	}
	write(t, conn, "deGET http://"+o+"/next HTTP/1.1\r\nHost: "+o+"\r\n\r\n")
	if r := readFull(t, conn, len(response)); r != response {
		t.Errorf("the client received %q", r)
	}
	<-conns
	<-conns
}

// An origin that closes an idle connection just as it is reused costs the
// client nothing when the request can be sent twice.
func TestRawHTTPRetryIdleConnection(t *testing.T) {
	const response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
	got := make(chan []byte, 2)
	conns := make(chan net.Conn, 4)
	o, setHandler := pendingOrigin(t)
	setHandler(func(conn net.Conn) {
		conns <- conn
		b := make([]byte, len("GET / HTTP/1.1\r\nHost: "+o+"\r\n\r\n"))
		if _, err := io.ReadFull(conn, b); err != nil {
			return
		}
		got <- b
		io.WriteString(conn, response)
	})

	_, addr := rawProxy(t)
	conn := dialProxy(t, addr)
	request := "GET / HTTP/1.1\r\nHost: " + o + "\r\n\r\n"
	write(t, conn, toProxy(request, o))
	if r := waitBytes(t, got); r != request {
		t.Errorf("the origin received %q", r)
	}
	readFull(t, conn, len(response))
	<-conns
	time.Sleep(100 * time.Millisecond)

	write(t, conn, toProxy(request, o))
	if r := waitBytes(t, got); r != request {
		t.Errorf("the origin received %q", r)
	}
	if r := readFull(t, conn, len(response)); r != response {
		t.Errorf("the client received %q, want the response to the request sent again", r)
	}
	<-conns
}

// A request with a body is not sent twice: the client gets an error response.
func TestRawHTTPNoRetryForRequestWithBody(t *testing.T) {
	conns := make(chan net.Conn, 4)
	o, setHandler := pendingOrigin(t)
	setHandler(func(conn net.Conn) {
		conns <- conn
		b := make([]byte, len("POST / HTTP/1.1\r\nHost: "+o+"\r\nContent-Length: 4\r\n\r\nbody"))
		if _, err := io.ReadFull(conn, b); err != nil {
			return
		}
		io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
	})

	_, addr := rawProxy(t)
	conn := dialProxy(t, addr)
	request := "POST / HTTP/1.1\r\nHost: " + o + "\r\nContent-Length: 4\r\n\r\nbody"
	write(t, conn, toProxy(request, o))
	readFull(t, conn, len("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"))
	<-conns
	time.Sleep(100 * time.Millisecond)

	write(t, conn, toProxy(request, o))
	res, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatalf("http.ReadResponse(): %v", err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusBadGateway {
		t.Errorf("status = %d, want 502", res.StatusCode)
	}
}

func TestRawHTTPOriginUnreachable(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen(): %v", err)
	}
	dead := l.Addr().String()
	l.Close()

	const response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
	got := make(chan []byte, 1)
	o, setHandler := pendingOrigin(t)
	request := "GET / HTTP/1.1\r\nHost: " + o + "\r\n\r\n"
	setHandler(canned(t, len(request), response, got))

	_, addr := rawProxy(t)
	conn := dialProxy(t, addr)
	write(t, conn, toProxy("GET / HTTP/1.1\r\nHost: "+dead+"\r\n\r\n", dead))
	res, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatalf("http.ReadResponse(): %v", err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusBadGateway {
		t.Errorf("status = %d, want 502", res.StatusCode)
	}

	// The connection is still good for a request that can be served.
	write(t, conn, toProxy(request, o))
	if r := waitBytes(t, got); r != request {
		t.Errorf("the origin received %q", r)
	}
	if r := readFull(t, conn, len(response)); r != response {
		t.Errorf("the client received %q", r)
	}
}

func TestRawHTTPCloseAfterResponse(t *testing.T) {
	cases := []struct{ name, request, response string }{
		{"the request asks to close", "GET / HTTP/1.1\r\nHost: ORIGIN\r\nConnection: close\r\n\r\n", "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"},
		{"the response asks to close", "GET / HTTP/1.1\r\nHost: ORIGIN\r\n\r\n", "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 2\r\n\r\nok"},
		{"http/1.0", "GET / HTTP/1.0\r\nHost: ORIGIN\r\n\r\n", "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := make(chan []byte, 1)
			closed := make(chan struct{}, 1)
			var o string
			o = origin(t, func(conn net.Conn) {
				b := make([]byte, len(strings.ReplaceAll(tc.request, "ORIGIN", o)))
				if _, err := io.ReadFull(conn, b); err != nil {
					return
				}
				got <- b
				io.WriteString(conn, tc.response)
				io.Copy(io.Discard, conn)
				closed <- struct{}{}
			})

			_, addr := rawProxy(t)
			conn := dialProxy(t, addr)
			write(t, conn, toProxy(strings.ReplaceAll(tc.request, "ORIGIN", o), o))
			waitBytes(t, got)
			if r := readToEnd(t, conn); r != tc.response {
				t.Errorf("the client received %q, want %q and the end of the connection", r, tc.response)
			}
			select {
			case <-closed:
			case <-time.After(rawTestTimeout):
				t.Error("the connection to the origin stayed open")
			}
		})
	}
}

// What a response to HEAD declares as its body is not there: the next
// response on the connection starts right after the head.
func TestRawHTTPHead(t *testing.T) {
	const response = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n"
	got := make(chan []byte, 2)
	o, setHandler := pendingOrigin(t)
	request := "HEAD / HTTP/1.1\r\nHost: " + o + "\r\n\r\n"
	setHandler(canned(t, len(request), response, got))

	_, addr := rawProxy(t)
	conn := dialProxy(t, addr)
	for i := 0; i < 2; i++ {
		write(t, conn, toProxy(request, o))
		if r := waitBytes(t, got); r != request {
			t.Errorf("the origin received %q", r)
		}
		if r := readFull(t, conn, len(response)); r != response {
			t.Errorf("the client received %q", r)
		}
	}
}
