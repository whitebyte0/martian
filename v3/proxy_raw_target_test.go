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
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/whitebyte0/martian/v3/martiantest"
	"github.com/whitebyte0/martian/v3/mitm"
)

// A request goes to the authority of its target when it has one, and to its
// Host field otherwise. The proxy ends a line by CRLF or by LF alone, so a
// bare CR leaves the request line glued to what follows it, and a Host field
// glued to the rest of its line. Such a request still goes where a server
// that ends lines at a bare CR sends it, and it goes as it was read.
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
			_, addr := rawProxy(t)
			o, toOrigin, toClient := wireSent(t, addr, tc.request, sent, response)
			if want := strings.ReplaceAll(sent, "ORIGIN", o); toOrigin != want {
				t.Errorf("the origin received\n got %q\nwant %q", toOrigin, want)
			}
			if toClient != response {
				t.Errorf("the client received %q, want %q", toClient, response)
			}
		})
	}
}

// The request modifiers get names the authority a glued Host field starts
// with, so that they can tell one host from it; its bytes are theirs to read
// with RawRequestHead.
func TestRawHTTPHostBehindBareCR(t *testing.T) {
	const response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
	got := make(chan []byte, 1)
	o, setHandler := pendingOrigin(t)
	request := "GET /t HTTP/1.1\r\nHost: " + o + "\rX-A: 1\r\n\r\n"
	setHandler(canned(t, len(request), response, got))

	p, addr := rawProxy(t)
	var host, urlHost, raw string
	tm := martiantest.NewModifier()
	tm.RequestFunc(func(req *http.Request) {
		host, urlHost = req.Host, req.URL.Host
		if h, ok := RawRequestHead(req); ok {
			raw = string(h.Raw)
		}
	})
	p.SetRequestModifier(tm)

	conn := dialProxy(t, addr)
	write(t, conn, request)
	if r := waitBytes(t, got); r != request {
		t.Errorf("the origin received\n got %q\nwant %q", r, request)
	}
	readFull(t, conn, len(response))
	if host != o || urlHost != o {
		t.Errorf("the modifier saw Host %q and URL host %q, want %q", host, urlHost, o)
	}
	if raw != request {
		t.Errorf("the modifier read the head\n got %q\nwant %q", raw, request)
	}
}

// Inside a MITM'd connection the request has no authority but its Host field:
// one glued to the rest of its line still names where the request goes.
func TestRawHTTPMITMHostBehindBareCR(t *testing.T) {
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
	request = "GET /t HTTP/1.1\r\nHost: localhost:" + port + "\rX-A: 1\r\n\r\n"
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
