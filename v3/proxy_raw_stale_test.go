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
	"fmt"
	"io"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/whitebyte0/martian/v3/martiantest"
)

// answeringOrigin is an origin that answers each request it reads with a
// response of its own, and keeps the connection for the next one. extra is
// called after the first response, for whatever the origin sends that no
// request of the proxy's asked for.
func answeringOrigin(extra func(conn net.Conn)) func(net.Conn) {
	return func(conn net.Conn) {
		br := bufio.NewReader(conn)
		for i := 0; ; i++ {
			if _, err := http.ReadRequest(br); err != nil {
				return
			}
			fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nX-N: %d\r\nContent-Length: 1\r\n\r\n%d", i+1, i+1)
			if i == 0 && extra != nil {
				extra(conn)
			}
		}
	}
}

const smuggled = "HTTP/1.1 200 OK\r\nX-Smuggled: yes\r\nContent-Length: 8\r\n\r\nsmuggled"

// The origin answers a request with two responses, as it does to a request
// with one smuggled after it. The second is already waiting when the proxy
// writes the next request on the connection, and goes to that one as its
// response: which RawResponseStale says, when the look for it is switched on.
func TestRawResponseStale(t *testing.T) {
	cases := []struct {
		name  string
		extra func(conn net.Conn)
		check time.Duration
		stale bool
	}{
		{"sent with the first response", func(conn net.Conn) { io.WriteString(conn, smuggled) }, 250 * time.Microsecond, true},
		{"sent after the first response was read", func(conn net.Conn) {
			time.Sleep(100 * time.Millisecond)
			io.WriteString(conn, smuggled)
		}, 250 * time.Microsecond, true},
		{"the look switched off", func(conn net.Conn) { io.WriteString(conn, smuggled) }, 0, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			o := origin(t, answeringOrigin(tc.extra))
			p, addr := rawProxy(t)
			p.RawStaleCheck = tc.check
			stale := make(chan bool, 4)
			tm := martiantest.NewModifier()
			tm.ResponseFunc(func(res *http.Response) { stale <- RawResponseStale(res) })
			p.SetResponseModifier(tm)

			conn := dialProxy(t, addr)
			write(t, conn, toProxy("GET /1 HTTP/1.1\r\nHost: "+o+"\r\n\r\n", o))
			first := "HTTP/1.1 200 OK\r\nX-N: 1\r\nContent-Length: 1\r\n\r\n1"
			if r := readFull(t, conn, len(first)); r != first {
				t.Fatalf("the client received %q, want %q", r, first)
			}
			if s := waitStale(t, stale); s {
				t.Error("the response to the first request was reported stale")
			}
			// The second response has time to arrive before the next request.
			time.Sleep(300 * time.Millisecond)
			write(t, conn, toProxy("GET /2 HTTP/1.1\r\nHost: "+o+"\r\n\r\n", o))
			if r := readFull(t, conn, len(smuggled)); r != smuggled {
				t.Fatalf("the client received %q, want the response that was waiting, %q", r, smuggled)
			}
			if s := waitStale(t, stale); s != tc.stale {
				t.Errorf("the response that was waiting was reported stale %v, want %v", s, tc.stale)
			}
		})
	}
}

// Responses made for the requests they answer are not reported stale: neither
// on a connection used for the first time, nor behind another request on the
// same connection, nor on one that was used before.
func TestRawResponseNotStale(t *testing.T) {
	o := origin(t, answeringOrigin(nil))
	p, addr := rawProxy(t)
	p.RawStaleCheck = 250 * time.Microsecond
	stale := make(chan bool, 8)
	tm := martiantest.NewModifier()
	tm.ResponseFunc(func(res *http.Response) { stale <- RawResponseStale(res) })
	p.SetResponseModifier(tm)

	conn := dialProxy(t, addr)
	request := func(i int) string { return toProxy(fmt.Sprintf("GET /%d HTTP/1.1\r\nHost: %s\r\n\r\n", i, o), o) }
	response := func(i int) string {
		return fmt.Sprintf("HTTP/1.1 200 OK\r\nX-N: %d\r\nContent-Length: 1\r\n\r\n%d", i, i)
	}
	read := func(i int) {
		t.Helper()
		if r := readFull(t, conn, len(response(i))); r != response(i) {
			t.Fatalf("the client received %q, want %q", r, response(i))
		}
		if s := waitStale(t, stale); s {
			t.Errorf("the response to request %d was reported stale", i)
		}
	}
	// The first two requests go out together, before any response comes.
	write(t, conn, request(1)+request(2))
	read(1)
	read(2)
	// The third follows the responses, on the connection the first two used.
	write(t, conn, request(3))
	read(3)
}

// waitStale waits for the next response the modifier was told of.
func waitStale(t *testing.T, stale <-chan bool) bool {
	t.Helper()
	select {
	case s := <-stale:
		return s
	case <-time.After(rawTestTimeout):
		t.Fatal("the response modifier was not called")
		return false
	}
}
