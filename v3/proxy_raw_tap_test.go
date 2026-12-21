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
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/whitebyte0/martian/v3/martiantest"
)

type tapCall struct {
	wire     string
	complete bool
}

// waitTap waits for RawTap to be told of a request.
func waitTap(t *testing.T, taps <-chan tapCall) tapCall {
	t.Helper()
	select {
	case c := <-taps:
		return c
	case <-time.After(rawTestTimeout):
		t.Fatal("RawTap was not called")
		return tapCall{}
	}
}

// noTap fails the test when RawTap is called for a request.
func noTap(t *testing.T, taps <-chan tapCall) {
	t.Helper()
	select {
	case c := <-taps:
		t.Fatalf("RawTap was called with %q", c.wire)
	case <-time.After(200 * time.Millisecond):
	}
}

// RawTap is told what the proxy wrote to the origin: the head and the body
// exactly as they were sent, with the changes of the modifiers in them.
func TestRawTap(t *testing.T) {
	const response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
	unchanged := func(*http.Request) {}
	cases := []struct {
		name    string
		request string
		edit    func(*http.Request)
		sent    string // what the origin receives; the request as it came when empty
	}{
		{"no body", "GET /p?q=1 HTTP/1.1\r\nHost: ORIGIN\r\nx-A:   1 \r\n\r\n", unchanged, ""},
		{"bare lf", "POST /p HTTP/1.1\nHost: ORIGIN\nContent-Length: 5\nX: y\n\nhello", unchanged, ""},
		{"chunked body read by a modifier",
			"POST / HTTP/1.1\r\nHost: ORIGIN\r\nTransfer-Encoding: chunked\r\nTrailer: x-check\r\n\r\n5;ext=1\r\nhello\r\n0\r\nx-check: yes\r\n\r\n",
			func(req *http.Request) {
				_, body := putBack(req.Body)
				req.Body = body
			}, ""},
		{"edited header", "GET /p HTTP/1.1\r\nHost: ORIGIN\r\nx-A:   1 \r\n\r\n",
			func(req *http.Request) { req.Header.Set("X-A", "2") },
			"GET /p HTTP/1.1\r\nHost: ORIGIN\r\nx-A: 2\r\n\r\n"},
		{"replaced body", "POST / HTTP/1.1\r\nHost: ORIGIN\r\nContent-Length: 5\r\n\r\nhello",
			func(req *http.Request) {
				req.Body = io.NopCloser(strings.NewReader("hello"))
				req.ContentLength = 5
				req.Header.Set("X-A", "2")
			},
			"POST / HTTP/1.1\r\nHost: ORIGIN\r\nContent-Length: 5\r\nX-A: 2\r\n\r\nhello"},
		{"content sent with another framing", "POST / HTTP/1.1\r\nHost: ORIGIN\r\nContent-Length: 5\r\n\r\nhello",
			func(req *http.Request) {
				_, body := putBack(req.Body)
				req.Body = body
				req.ContentLength = -1
				req.TransferEncoding = []string{"chunked"}
			},
			"POST / HTTP/1.1\r\nHost: ORIGIN\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n"},
		{"content sent with a content length", "POST / HTTP/1.1\r\nHost: ORIGIN\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
			func(req *http.Request) {
				_, body := putBack(req.Body)
				req.Body = body
				req.ContentLength, req.TransferEncoding = 5, nil
			},
			"POST / HTTP/1.1\r\nHost: ORIGIN\r\nContent-Length: 5\r\n\r\nhello"},
		{"framing changed without reading the body", "POST / HTTP/1.1\r\nHost: ORIGIN\r\nContent-Length: 5\r\n\r\nhello",
			func(req *http.Request) {
				req.ContentLength = -1
				req.TransferEncoding = []string{"chunked"}
			},
			"POST / HTTP/1.1\r\nHost: ORIGIN\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			taps := make(chan tapCall, 4)
			got := make(chan []byte, 4)
			o, setHandler := pendingOrigin(t)
			request := strings.ReplaceAll(tc.request, "ORIGIN", o)
			sent := request
			if tc.sent != "" {
				sent = strings.ReplaceAll(tc.sent, "ORIGIN", o)
			}
			setHandler(canned(t, len(sent), response, got))

			p, addr := rawProxy(t)
			tm := martiantest.NewModifier()
			tm.RequestFunc(tc.edit)
			p.SetRequestModifier(tm)
			p.RawTap = func(req *http.Request, wire []byte, complete bool) {
				taps <- tapCall{string(wire), complete}
			}

			conn := dialProxy(t, addr)
			write(t, conn, toProxy(request, o))
			if r := waitBytes(t, got); r != sent {
				t.Errorf("the origin received\n got %q\nwant %q", r, sent)
			}
			if c := waitTap(t, taps); c.wire != sent || !c.complete {
				t.Errorf("RawTap got %q (complete %v), want %q", c.wire, c.complete, sent)
			}
			readFull(t, conn, len(response))
		})
	}
}

// The body of a request may still be on its way when its head was sent; what
// the tap is told covers all of it.
func TestRawTapStreamsBody(t *testing.T) {
	const response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
	const body = "0123456789012345678901234567890123456789"
	taps := make(chan tapCall, 4)
	got := make(chan []byte, 4)
	o, setHandler := pendingOrigin(t)
	request := "POST / HTTP/1.1\r\nHost: " + o + "\r\nContent-Length: 40\r\n\r\n" + body
	setHandler(canned(t, len(request), response, got))

	p, addr := rawProxy(t)
	p.RawTap = func(req *http.Request, wire []byte, complete bool) {
		taps <- tapCall{string(wire), complete}
	}

	conn := dialProxy(t, addr)
	write(t, conn, toProxy(request[:len(request)-len(body)], o))
	// The head goes out before the body arrives.
	time.Sleep(300 * time.Millisecond)
	write(t, conn, body)
	if r := waitBytes(t, got); r != request {
		t.Errorf("the origin received\n got %q\nwant %q", r, request)
	}
	if c := waitTap(t, taps); c.wire != request || !c.complete {
		t.Errorf("RawTap got %q (complete %v), want %q", c.wire, c.complete, request)
	}
	readFull(t, conn, len(response))
}

// When the framing of a body is broken, the rest of the connection is passed
// on untouched. The tap is told of the request when its framing broke, and
// again with the rest once the relay ends.
func TestRawTapRelaysRest(t *testing.T) {
	const response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
	taps := make(chan tapCall, 4)
	got := make(chan string, 16)
	o := origin(t, relayed(t, response, got))

	p, addr := rawProxy(t)
	tm := martiantest.NewModifier()
	tm.RequestFunc(func(req *http.Request) {
		_, body := putBack(req.Body)
		req.Body = body
	})
	p.SetRequestModifier(tm)
	p.RawTap = func(req *http.Request, wire []byte, complete bool) {
		taps <- tapCall{string(wire), complete}
	}

	conn := dialProxy(t, addr)
	head := "POST / HTTP/1.1\r\nHost: " + o + "\r\nTransfer-Encoding: chunked\r\n\r\n"
	wire := head + "zz\r\nhello\r\n\r\nGET /after HTTP/1.1\r\nHost: " + o + "\r\n\r\n"
	write(t, conn, toProxy(wire, o))
	if r := collect(t, got, len(wire)); r != wire {
		t.Errorf("the origin received\n got %q\nwant %q", r, wire)
	}
	readFull(t, conn, len(response))
	// Told at once of what came up to where the framing broke.
	if c := waitTap(t, taps); c.wire != head+"zz\r\n" || !c.complete {
		t.Errorf("RawTap got %q (complete %v), want %q", c.wire, c.complete, head+"zz\r\n")
	}
	if tc, ok := conn.(*net.TCPConn); ok {
		tc.CloseWrite()
	}
	if c := waitTap(t, taps); c.wire != wire || !c.complete {
		t.Errorf("RawTap got %q (complete %v), want %q", c.wire, c.complete, wire)
	}
}

// The whole request is told before any of it is written, so that what a tap
// keeps is on record before the origin can answer.
func TestRawTapToldBeforeWriting(t *testing.T) {
	const response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
	request := "POST / HTTP/1.1\r\nHost: ORIGIN\r\nContent-Length: 5\r\n\r\nhello"
	got := make(chan []byte, 4)
	o, setHandler := pendingOrigin(t)
	wire := strings.ReplaceAll(request, "ORIGIN", o)
	setHandler(canned(t, len(wire), response, got))

	p, addr := rawProxy(t)
	tm := martiantest.NewModifier()
	tm.RequestFunc(func(req *http.Request) {
		_, body := putBack(req.Body)
		req.Body = body
	})
	p.SetRequestModifier(tm)
	var originHasIt bool
	p.RawTap = func(req *http.Request, b []byte, complete bool) {
		select {
		case <-got:
			originHasIt = true
		default:
		}
	}

	conn := dialProxy(t, addr)
	write(t, conn, toProxy(wire, o))
	if r := waitBytes(t, got); r != wire {
		t.Errorf("the origin received\n got %q\nwant %q", r, wire)
	}
	readFull(t, conn, len(response))
	if originHasIt {
		t.Error("RawTap was called after the origin had the request")
	}
}

// A request larger than what the tap keeps is reported truncated.
func TestRawTapTruncates(t *testing.T) {
	const response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
	taps := make(chan tapCall, 4)
	o, setHandler := pendingOrigin(t)
	request := "POST / HTTP/1.1\r\nHost: " + o + "\r\nContent-Length: 5\r\n\r\nhello"
	setHandler(canned(t, len(request), response, make(chan []byte, 4)))

	p, addr := rawProxy(t)
	p.RawTapLimit = 24
	p.RawTap = func(req *http.Request, wire []byte, complete bool) {
		taps <- tapCall{string(wire), complete}
	}

	conn := dialProxy(t, addr)
	write(t, conn, toProxy(request, o))
	if c := waitTap(t, taps); c.wire != request[:24] || c.complete {
		t.Errorf("RawTap got %q (complete %v), want the first 24 bytes, incomplete", c.wire, c.complete)
	}
	readFull(t, conn, len(response))
}

// deadAddr returns a port nobody listens on.
func deadAddr(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen(): %v", err)
	}
	addr := l.Addr().String()
	l.Close()
	return addr
}

// readBody is a request modifier that reads the body and puts it back.
func readBody(req *http.Request) {
	_, body := putBack(req.Body)
	req.Body = body
}

// A request the proxy did not write to an origin is told with the bytes it
// would have been written with: one it answers itself, one it refuses, and one
// whose origin it cannot reach. One whose head cannot be made is not told.
func TestRawTapUnsentRequests(t *testing.T) {
	cases := []struct {
		name    string
		request string
		edit    func(*http.Request)
		want    string // "" when the request is not told
	}{
		{"answered by the proxy", "GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n",
			func(req *http.Request) { NewContext(req).SkipRoundTrip() },
			"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"},
		{"answered by the proxy, with a body", "POST http://example.com/ HTTP/1.1\r\nHost: example.com\r\nContent-Length: 5\r\n\r\nhello",
			func(req *http.Request) {
				readBody(req)
				NewContext(req).SkipRoundTrip()
			},
			"POST / HTTP/1.1\r\nHost: example.com\r\nContent-Length: 5\r\n\r\nhello"},
		{"refused: no URL in the request line", "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n",
			func(*http.Request) {},
			"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"},
		{"origin unreachable", "GET http://DEAD/ HTTP/1.1\r\nHost: DEAD\r\n\r\n",
			func(*http.Request) {},
			"GET / HTTP/1.1\r\nHost: DEAD\r\n\r\n"},
		{"origin unreachable, with a body", "POST http://DEAD/ HTTP/1.1\r\nHost: DEAD\r\nContent-Length: 5\r\n\r\nhello",
			readBody,
			"POST / HTTP/1.1\r\nHost: DEAD\r\nContent-Length: 5\r\n\r\nhello"},
		{"no head to write", "GET ftp://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n",
			func(*http.Request) {}, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			taps := make(chan tapCall, 4)
			p, addr := rawProxy(t)
			tm := martiantest.NewModifier()
			tm.RequestFunc(tc.edit)
			p.SetRequestModifier(tm)
			p.RawTap = func(req *http.Request, wire []byte, complete bool) {
				taps <- tapCall{string(wire), complete}
			}

			dead := deadAddr(t)
			request := strings.ReplaceAll(tc.request, "DEAD", dead)
			conn := dialProxy(t, addr)
			write(t, conn, request)
			if head := readHead(t, conn); !strings.HasPrefix(head, "HTTP/1.1 ") {
				t.Errorf("the client got %q, want a response", head)
			}
			if tc.want == "" {
				noTap(t, taps)
				return
			}
			want := strings.ReplaceAll(tc.want, "DEAD", dead)
			if c := waitTap(t, taps); c.wire != want || !c.complete {
				t.Errorf("RawTap got %q (complete %v), want %q", c.wire, c.complete, want)
			}
		})
	}
}

// No more than the tap limit is kept of a request the proxy did not write
// either: what it is told of one with a body is cut off at the limit.
func TestRawTapTruncatesUnsent(t *testing.T) {
	const request = "POST / HTTP/1.1\r\nHost: DEAD\r\nContent-Length: 5\r\n\r\nhello"
	const chunked = "POST / HTTP/1.1\r\nHost: DEAD\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n"
	replaced := func(framing string) func(*http.Request) {
		return func(req *http.Request) {
			io.ReadAll(req.Body)
			req.Body = io.NopCloser(strings.NewReader("hello"))
			if framing == "chunked" {
				req.ContentLength, req.TransferEncoding = -1, []string{"chunked"}
			}
		}
	}
	cases := []struct {
		name string
		edit func(*http.Request)
		sent string // what the request would have been written as
	}{
		{"body read by a modifier", readBody, request},
		{"body put in place by a modifier", replaced("length"), request},
		{"body put in place by a modifier, chunked", replaced("chunked"), chunked},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			taps := make(chan tapCall, 4)
			p, addr := rawProxy(t)
			tm := martiantest.NewModifier()
			tm.RequestFunc(tc.edit)
			p.SetRequestModifier(tm)
			p.RawTap = func(req *http.Request, wire []byte, complete bool) {
				taps <- tapCall{string(wire), complete}
			}

			dead := deadAddr(t)
			sent := strings.ReplaceAll(tc.sent, "DEAD", dead)
			p.RawTapLimit = int64(len(sent) - 3)
			conn := dialProxy(t, addr)
			write(t, conn, toProxy(strings.ReplaceAll(request, "DEAD", dead), dead))
			if head := readHead(t, conn); !strings.HasPrefix(head, "HTTP/1.1 ") {
				t.Errorf("the client got %q, want a response", head)
			}
			want := sent[:len(sent)-3]
			if c := waitTap(t, taps); c.wire != want || c.complete {
				t.Errorf("RawTap got %q (complete %v), want %q, incomplete", c.wire, c.complete, want)
			}
		})
	}
}
