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
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/whitebyte0/martian/v3/martiantest"
)

// A request that comes to the proxy directly says where it goes in its
// request line, with a URL. One with a path for a target, as a client writes
// to an origin server, is not sent, whatever its Host field says. The client
// is answered with 400, and the connection ends with the answer, for the rest
// of the request is not read. The request modifiers still see the request, so
// that it can be recorded: they see it with a URL that names no host.
func TestRawHTTPRefusesRequestWithoutURL(t *testing.T) {
	cases := []struct {
		name    string
		request string
		parsed  bool // the proxy can parse the request line and the head
	}{
		{"a path for a target", "GET / HTTP/1.1\r\nHost: ORIGIN\r\n\r\n", true},
		{"a path for a target, HTTP/1.0", "GET / HTTP/1.0\r\nHost: ORIGIN\r\n\r\n", true},
		{"with a body", "POST / HTTP/1.1\r\nHost: ORIGIN\r\nContent-Length: 5\r\n\r\nhello", true},
		{"asterisk-form", "OPTIONS * HTTP/1.1\r\nHost: ORIGIN\r\n\r\n", true},
		{"without a Host field", "GET / HTTP/1.1\r\n\r\n", true},
		{"a URL without an authority", "GET http:///t HTTP/1.1\r\nHost: ORIGIN\r\n\r\n", true},
		{"an authority that does not parse", "GET http://[::1/ HTTP/1.1\r\nHost: ORIGIN\r\n\r\n", true},
		{"a Host field glued to the next", "GET / HTTP/1.1\r\nHost: ORIGIN\rX-A: 1\r\n\r\n", true},
		{"a request line glued to the next", "GET /t HTTP/1.1\rHost: ORIGIN\r\n\r\n", false},
		{"two spaces in the request line", "GET  /t HTTP/1.1\r\nHost: ORIGIN\r\n\r\n", false},
		{"two spaces in the request line, without a Host field", "GET  /t HTTP/1.1\r\nX-A: 1\r\n\r\n", false},
		{"not a request line", "NOT-HTTP /x\r\nHost: ORIGIN\r\n\r\n", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// The request is not to reach an origin server.
			reached := make(chan struct{}, 1)
			o := origin(t, func(net.Conn) { reached <- struct{}{} })

			p, addr := rawProxy(t)
			var req *http.Request
			var body []byte
			tm := martiantest.NewModifier()
			tm.RequestFunc(func(r *http.Request) {
				req = r
				body, _ = io.ReadAll(r.Body)
			})
			p.SetRequestModifier(tm)
			var tapped []byte
			p.RawTap = func(_ *http.Request, wire []byte, _ bool) { tapped = wire }

			conn := dialProxy(t, addr)
			request := strings.ReplaceAll(tc.request, "ORIGIN", o)
			write(t, conn, request)
			br := bufio.NewReader(conn)
			res, err := http.ReadResponse(br, nil)
			if err != nil {
				t.Fatalf("http.ReadResponse(): %v", err)
			}
			got, _ := io.ReadAll(res.Body)
			res.Body.Close()
			if res.StatusCode != http.StatusBadRequest {
				t.Errorf("the client received %d, want 400", res.StatusCode)
			}
			if !strings.Contains(string(got), "its request line names no URL") ||
				!strings.Contains(string(got), "The Host field does not say where a request is sent.") {
				t.Errorf("the client received %q, want to be told why the request was not sent", got)
			}
			if w := res.Header.Get("Warning"); !strings.Contains(w, errRawNoURL.Error()) {
				t.Errorf("Warning %q, want it to carry %q", w, errRawNoURL)
			}
			if !res.Close {
				t.Error("the answer does not end the connection")
			}
			if rest, _ := io.ReadAll(br); len(rest) > 0 {
				t.Errorf("the client received %q after the answer", rest)
			}
			select {
			case <-reached:
				t.Error("the request reached an origin server")
			case <-time.After(200 * time.Millisecond):
			}

			if !tc.parsed {
				if req != nil || tapped != nil {
					t.Errorf("a request the proxy cannot parse was handed on: the modifiers saw %v, the tap was told of %q", req, tapped)
				}
				return
			}
			if req == nil {
				t.Fatal("the request modifiers did not see the request")
			}
			if req.URL.Host != "" {
				t.Errorf("the modifiers saw a request whose URL names %q: nothing of it says where it is sent", req.URL.Host)
			}
			wantHost := o
			if tc.name == "without a Host field" {
				wantHost = ""
			}
			if req.Host != wantHost {
				t.Errorf("the modifiers saw Host %q, want %q", req.Host, wantHost)
			}
			if len(body) > 0 {
				t.Errorf("the modifiers were given the body of a request that is not sent: %q", body)
			}
			head := request
			if i := strings.Index(request, "\r\n\r\n"); i >= 0 {
				head = request[:i+4]
			}
			if string(tapped) != head {
				t.Errorf("the tap was told of\n got %q\nwant %q", tapped, head)
			}
		})
	}
}

// A request with a path only that follows one with a URL on the same client
// connection is written to the connection that one opened, as it came: a
// request hidden in the body of another looks like that. Its Host field is
// not asked: no connection is made to the host it names, and the modifiers
// see no host in its URL. Once that connection is gone, such a request is
// refused like the first.
func TestRawHTTPPathOnlyFollowsTheStream(t *testing.T) {
	const response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
	reached := make(chan struct{}, 1)
	other := origin(t, func(net.Conn) { reached <- struct{}{} })
	got := make(chan string, 4)
	conns := make(chan net.Conn, 4)
	o, setHandler := pendingOrigin(t)
	first := "GET http://" + o + "/ HTTP/1.1\r\nHost: " + o + "\r\n\r\n"
	hidden := "GET /hidden HTTP/1.1\r\nHost: " + other + "\r\nX-Smuggled: 1\r\n\r\n"
	setHandler(func(conn net.Conn) {
		conns <- conn
		for _, w := range []string{"GET / HTTP/1.1\r\nHost: " + o + "\r\n\r\n", hidden} {
			b := make([]byte, len(w))
			if _, err := io.ReadFull(conn, b); err != nil {
				return
			}
			got <- string(b)
			io.WriteString(conn, response)
		}
		// Keep the connection until the proxy is done with it.
		b := make([]byte, 1)
		conn.Read(b)
	})

	p, addr := rawProxy(t)
	var seen []string
	tm := martiantest.NewModifier()
	tm.RequestFunc(func(req *http.Request) { seen = append(seen, req.URL.Host+" "+req.Host) })
	p.SetRequestModifier(tm)

	conn := dialProxy(t, addr)
	write(t, conn, first+hidden)
	for _, want := range []string{"GET / HTTP/1.1\r\nHost: " + o + "\r\n\r\n", hidden} {
		select {
		case r := <-got:
			if r != want {
				t.Errorf("the origin received\n got %q\nwant %q", r, want)
			}
		case <-time.After(rawTestTimeout):
			t.Fatalf("the origin did not receive %q", want)
		}
		readFull(t, conn, len(response))
	}
	<-conns
	select {
	case c := <-conns:
		t.Errorf("the request with a path only opened another connection, to %s", c.RemoteAddr())
	case <-time.After(200 * time.Millisecond):
	}
	select {
	case <-reached:
		t.Errorf("a connection was made to the host the Host field names")
	default:
	}
	if len(seen) != 2 || seen[0] != o+" "+o || seen[1] != " "+other {
		t.Errorf("the modifiers saw (URL host, Host) %q, want %q", seen, []string{o + " " + o, " " + other})
	}
}

// The first request of a connection says where its stream goes, also when the
// connection it opened did not last: a request with a path only that follows
// it is sent again to the same origin, on a new connection, and to no other
// host.
func TestRawHTTPPathOnlyFollowsTheStreamToANewConnection(t *testing.T) {
	const response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
	got := make(chan string, 4)
	o, setHandler := pendingOrigin(t)
	setHandler(func(conn net.Conn) {
		buf := make([]byte, 4096)
		n, _ := conn.Read(buf)
		got <- string(buf[:n])
		io.WriteString(conn, response)
		// The origin hangs up without saying so; the client's connection stays.
	})
	other := origin(t, func(c net.Conn) {
		b := make([]byte, 4096)
		n, _ := c.Read(b)
		got <- "the host the Host field names received " + string(b[:n])
	})

	_, addr := rawProxy(t)
	conn := dialProxy(t, addr)
	write(t, conn, "GET http://"+o+"/ HTTP/1.1\r\nHost: "+o+"\r\n\r\n")
	if r := waitString(t, got); r != "GET / HTTP/1.1\r\nHost: "+o+"\r\n\r\n" {
		t.Errorf("the origin received %q", r)
	}
	readFull(t, conn, len(response))
	time.Sleep(200 * time.Millisecond) // the origin's connection is gone

	write(t, conn, "GET /late HTTP/1.1\r\nHost: "+other+"\r\n\r\n")
	if r := waitString(t, got); r != "GET /late HTTP/1.1\r\nHost: "+other+"\r\n\r\n" {
		t.Errorf("the origin received %q, want the request as it came, on a new connection", r)
	}
	if r := readFull(t, conn, len(response)); r != response {
		t.Errorf("the client received %q, want %q", r, response)
	}
	select {
	case r := <-got:
		t.Error(r)
	case <-time.After(200 * time.Millisecond):
	}
}

// waitString waits for the next string reported on got.
func waitString(t *testing.T, got <-chan string) string {
	t.Helper()
	select {
	case s := <-got:
		return s
	case <-time.After(rawTestTimeout):
		t.Fatal("nothing was reported")
		return ""
	}
}

// Through an upstream proxy a request with a path only that follows one with
// a URL is written in absolute-form, with the authority of the stream and not
// the one its Host field names.
func TestRawHTTPPathOnlyFollowsTheStreamThroughUpstreamProxy(t *testing.T) {
	got := make(chan string, 2)
	up := origin(t, func(conn net.Conn) {
		br := bufio.NewReader(conn)
		for i := 0; i < 2; i++ {
			buf := make([]byte, 4096)
			n, _ := br.Read(buf)
			got <- string(buf[:n])
			io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
		}
	})
	p, addr := rawProxy(t)
	p.SetUpstreamProxy(&url.URL{Scheme: "http", Host: up})

	const response = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"
	conn := dialProxy(t, addr)
	write(t, conn, "GET http://example.test/first HTTP/1.1\r\nHost: example.test\r\n\r\n")
	if r := waitString(t, got); r != "GET http://example.test/first HTTP/1.1\r\nHost: example.test\r\n\r\n" {
		t.Errorf("the upstream proxy received %q", r)
	}
	readFull(t, conn, len(response))

	write(t, conn, "GET /second HTTP/1.1\r\nHost: other.example\r\n\r\n")
	if r := waitString(t, got); r != "GET http://example.test:80/second HTTP/1.1\r\nHost: other.example\r\n\r\n" {
		t.Errorf("the upstream proxy received %q", r)
	}
	readFull(t, conn, len(response))
}

// Inside a MITM'd connection a request goes to the authority of its target
// when it has one, and to its Host field otherwise. The proxy ends a line by
// CRLF or by LF alone, so a bare CR leaves the request line glued to what
// follows it, and a Host field glued to the rest of its line. Such a request
// still goes where a server that ends lines at a bare CR sends it, and it goes
// as it was read.
func TestRawHTTPTargetBehindBareCR(t *testing.T) {
	const response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
	// A request with an absolute target is written with its request line in
	// origin-form: that is the one way the origin does not receive it as it
	// was read.
	originForm := map[string]string{
		"absolute target, Host field glued": "GET /t HTTP/1.1\r\nHost: other.example\rX-A: 1\r\n\r\n",
	}
	cases := []struct{ name, request string }{
		{"origin-form, Host field glued", "GET /t HTTP/1.1\r\nHost: ORIGIN\rX-A: 1\r\n\r\n"},
		{"origin-form, Host field glued, with a body", "POST /t HTTP/1.1\r\nHost: ORIGIN\rX-A: 1\r\nContent-Length: 5\r\n\r\nhello"},
		{"absolute target, Host field glued", "GET http://ORIGIN/t HTTP/1.1\r\nHost: other.example\rX-A: 1\r\n\r\n"},
		{"origin-form, request line glued", "GET /t HTTP/1.1\rHost: ORIGIN\r\n\r\n"},
		{"absolute target, request line glued", "GET http://ORIGIN/t HTTP/1.1\rHost: other.example\r\n\r\n"},
		{"two spaces in the request line, Host field glued", "GET  /t HTTP/1.1\r\nHost: ORIGIN\rX-A: 1\r\n\r\n"},
		{"two spaces in the request line, absolute target", "GET  http://ORIGIN/t HTTP/1.1\r\nHost: other.example\r\n\r\n"},
		{"two spaces in the request line, line glued", "GET  /t HTTP/1.1\rHost: ORIGIN\rX-A: 1\r\n\r\n"},
		{"request line glued, Host field behind it", "GET /t HTTP/1.1\rX-First: 1\rHost: ORIGIN\r\n\r\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sent := tc.request
			if s, ok := originForm[tc.name]; ok {
				sent = s
			}
			o, toOrigin, toClient := mitmWireSent(t, tc.request, sent, response)
			if want := strings.ReplaceAll(sent, "ORIGIN", o); toOrigin != want {
				t.Errorf("the origin received\n got %q\nwant %q", toOrigin, want)
			}
			if toClient != response {
				t.Errorf("the client received %q, want %q", toClient, response)
			}
		})
	}
}

// The request modifiers get the name the authority of a glued Host field
// starts with, so that they can tell one host from it; its bytes are theirs to
// read with RawRequestHead.
func TestRawHTTPHostBehindBareCR(t *testing.T) {
	if *withHandler {
		t.Skip("skipping in handler mode")
	}
	const response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
	var host, urlHost, raw string
	p, addr := rawProxy(t)
	tm := martiantest.NewModifier()
	tm.RequestFunc(func(req *http.Request) {
		host, urlHost = req.Host, req.URL.Host
		if h, ok := RawRequestHead(req); ok {
			raw = string(h.Raw)
		}
	})
	p.SetRequestModifier(tm)

	request := "GET /t HTTP/1.1\r\nHost: ORIGIN\rX-A: 1\r\n\r\n"
	o, toOrigin, toClient := mitmSent(t, p, addr, request, request, response)
	if want := strings.ReplaceAll(request, "ORIGIN", o); toOrigin != want {
		t.Errorf("the origin received\n got %q\nwant %q", toOrigin, want)
	}
	if toClient != response {
		t.Errorf("the client received %q, want %q", toClient, response)
	}
	if host != o || urlHost != o {
		t.Errorf("the modifier saw Host %q and URL host %q, want %q", host, urlHost, o)
	}
	if raw != toOrigin {
		t.Errorf("the modifier read the head\n got %q\nwant %q", raw, toOrigin)
	}
}

// A client that sends plain HTTP through a connection it asked for with
// CONNECT, which the proxy answered with a connection of its own: it is a
// tunnel all the same. The request in it has a path for a target, and goes to
// its Host field.
func TestRawHTTPPlainHTTPInsideMITMConnect(t *testing.T) {
	if *withHandler {
		t.Skip("skipping in handler mode")
	}
	const response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
	got := make(chan []byte, 1)
	o, setHandler := pendingOrigin(t)
	request := "GET /p HTTP/1.1\r\nHost: " + o + "\r\n\r\n"
	setHandler(canned(t, len(request), response, got))

	mc, _ := mitmAuthority(t)
	p, addr := rawProxy(t)
	p.SetMITM(mc)

	conn := dialProxy(t, addr)
	write(t, conn, "CONNECT "+o+" HTTP/1.1\r\nHost: "+o+"\r\n\r\n"+request)
	if head := readHead(t, conn); !strings.HasPrefix(head, "HTTP/1.1 200") {
		t.Fatalf("the client received %q", head)
	}
	if r := waitBytes(t, got); r != request {
		t.Errorf("the origin received\n got %q\nwant %q", r, request)
	}
	if r := readFull(t, conn, len(response)); r != response {
		t.Errorf("the client received\n got %q\nwant %q", r, response)
	}
}
