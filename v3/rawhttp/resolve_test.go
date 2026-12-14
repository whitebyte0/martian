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

package rawhttp

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
)

// requestFor builds the request the way the proxy does: the header map is the
// one of the head without Host, which lives in req.Host.
func requestFor(t *testing.T, raw string) (*Head, *http.Request, *RequestView) {
	t.Helper()
	h, start := readHead(t, raw)
	rl, ok := ParseRequestLine(start)
	if !ok {
		t.Fatalf("%q is not a request line", start)
	}
	u, err := url.ParseRequestURI(rl.Target)
	if err != nil {
		t.Fatalf("parse target: %v", err)
	}
	req := &http.Request{Method: rl.Method, RequestURI: rl.Target, Proto: rl.Proto, URL: u, Header: h.Header()}
	req.Host = req.Header.Get("Host")
	delete(req.Header, "Host")
	return h, req, SnapshotRequest(req)
}

func resolveRequest(t *testing.T, h *Head, base *RequestView, req *http.Request) string {
	t.Helper()
	out, err := ResolveRequest(h, base, req)
	if err != nil {
		t.Fatalf("ResolveRequest: %v", err)
	}
	return string(out)
}

var untouchedHeads = []string{
	"GET /p?q=1 HTTP/1.1\r\nhOsT: a\r\nx-last: zz\r\nX-First: aa\r\ncontent-length: 5\r\nContent-Type:   text/plain  \r\n\r\n",
	"POST / HTTP/1.1\nHost: a\nContent-Length: 5\n\n",
	"GET / HTTP/1.1\r\nHost: a\r\nX-Long: p1\r\n  p2\r\nX-Tab:\tvalue\t\r\n\r\n",
	"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n",
	"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\n",
	"GET / HTTP/1.1\r\nHost: a\r\nX-Test : v\r\nno colon\r\nX-A: a\x00b\r\n\r\n",
	"GET / HTTP/1.1\r\nX-A: 1\r\nX-B: 2\r\nX-A: 3\r\n\r\n",
	"GET / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\nTrailer: x-check\r\nContent-Length: 05\r\n\r\n",
	"GET http://a/x HTTP/1.1\r\nHost: ignored\r\nX: y\r\n\r\n",
}

func TestResolveRequestUntouched(t *testing.T) {
	for _, raw := range untouchedHeads {
		h, req, base := requestFor(t, raw)
		if got := resolveRequest(t, h, base, req); got != raw {
			t.Errorf("untouched request changed:\n got %q\nwant %q", got, raw)
		}
	}
}

// A client writes an absolute-form request line to a proxy. An origin server
// gets it in origin-form, with only what follows the authority, written as it
// was; the rest of the head is as it came.
func TestResolveRequestOriginForm(t *testing.T) {
	cases := []struct{ name, in, want string }{
		{"path and query", "GET http://a/p%20ath?q=1 HTTP/1.1\r\nHost: ignored\r\nX: y\r\n\r\n", "GET /p%20ath?q=1 HTTP/1.1\r\nHost: ignored\r\nX: y\r\n\r\n"},
		{"no path", "GET http://a HTTP/1.1\r\nHost: a\r\n\r\n", "GET / HTTP/1.1\r\nHost: a\r\n\r\n"},
		{"only a query", "GET http://a?q=1 HTTP/1.1\r\nHost: a\r\n\r\n", "GET /?q=1 HTTP/1.1\r\nHost: a\r\n\r\n"},
		{"userinfo and port", "GET http://u:pw@a:8080/x HTTP/1.1\r\nHost: a:8080\r\n\r\n", "GET /x HTTP/1.1\r\nHost: a:8080\r\n\r\n"},
		{"a target net/http rejects", "GET http://[::1/ HTTP/1.1\r\nHost: [::1]\r\nX-A: 1\r\n\r\n", "GET / HTTP/1.1\r\nHost: [::1]\r\nX-A: 1\r\n\r\n"},
		{"bare lf lines", "GET http://a/x HTTP/1.1\nHost: a\n\n", "GET /x HTTP/1.1\nHost: a\n\n"},
		{"origin-form stays", "GET /x?q=1 HTTP/1.1\r\nHost: a\r\n\r\n", "GET /x?q=1 HTTP/1.1\r\nHost: a\r\n\r\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h, start := readHead(t, tc.in)
			rl, ok := ParseRequestLine(start)
			if !ok {
				t.Fatalf("%q is not a request line", start)
			}
			req := &http.Request{Method: rl.Method, RequestURI: rl.Target, Proto: rl.Proto, Header: h.Header()}
			req.URL = parseLikeProxy(t, rl.Target)
			req.Host = req.Header.Get("Host")
			delete(req.Header, "Host")
			out, err := ResolveRequestOriginForm(h, SnapshotRequest(req), req)
			if err != nil {
				t.Fatalf("ResolveRequestOriginForm: %v", err)
			}
			if string(out) != tc.want {
				t.Errorf("got %q, want %q", out, tc.want)
			}
		})
	}

	t.Run("the path was changed", func(t *testing.T) {
		h, req, base := requestFor(t, "GET http://a/p%20ath?q=1 HTTP/1.1\r\nHost: a\r\n\r\n")
		req.URL.Path = "/other"
		out, err := ResolveRequestOriginForm(h, base, req)
		if err != nil || string(out) != "GET /other?q=1 HTTP/1.1\r\nHost: a\r\n\r\n" {
			t.Errorf("got %q, %v", out, err)
		}
	})

	t.Run("through a proxy the line stays absolute", func(t *testing.T) {
		raw := "GET http://a/p%20ath?q=1 HTTP/1.1\r\nHost: ignored\r\nX: y\r\n\r\n"
		h, req, base := requestFor(t, raw)
		if got := resolveRequest(t, h, base, req); got != raw {
			t.Errorf("got %q, want %q", got, raw)
		}
	})
}

// parseLikeProxy parses a request target the way the proxy does, whatever
// net/http makes of it.
func parseLikeProxy(t *testing.T, target string) *url.URL {
	t.Helper()
	if u, err := url.ParseRequestURI(target); err == nil {
		return u
	}
	if u, err := url.Parse(target); err == nil {
		return u
	}
	return &url.URL{Path: target}
}

func TestResolveRequestEdits(t *testing.T) {
	t.Run("one value edited", func(t *testing.T) {
		raw := "POST /p HTTP/1.1\r\nhOsT: a\r\nx-last: zz\r\ncontent-length: 5\r\nX-First: aa\r\n\r\n"
		h, req, base := requestFor(t, raw)
		req.Header.Set("X-First", "bb")
		want := "POST /p HTTP/1.1\r\nhOsT: a\r\nx-last: zz\r\ncontent-length: 5\r\nX-First: bb\r\n\r\n"
		if got := resolveRequest(t, h, base, req); got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	})

	t.Run("original name spelling is kept for a changed value", func(t *testing.T) {
		raw := "GET / HTTP/1.1\r\nHost: a\r\nx-cUsToM: 1\r\nX-Other: 2\r\n\r\n"
		h, req, base := requestFor(t, raw)
		req.Header.Set("x-custom", "2")
		want := "GET / HTTP/1.1\r\nHost: a\r\nx-cUsToM: 2\r\nX-Other: 2\r\n\r\n"
		if got := resolveRequest(t, h, base, req); got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	})

	t.Run("second value of a multi-valued header", func(t *testing.T) {
		raw := "GET / HTTP/1.1\r\nHost: a\r\nX-A: 1\r\nX-B: 2\r\nX-A: 3\r\n\r\n"
		h, req, base := requestFor(t, raw)
		req.Header["X-A"] = []string{"1", "4"}
		want := "GET / HTTP/1.1\r\nHost: a\r\nX-A: 1\r\nX-B: 2\r\nX-A: 4\r\n\r\n"
		if got := resolveRequest(t, h, base, req); got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	})

	t.Run("added and removed", func(t *testing.T) {
		raw := "GET / HTTP/1.1\nHost: a\nZ-Old: 1\nA-Keep: k\n\n"
		h, req, base := requestFor(t, raw)
		req.Header.Del("Z-Old")
		req.Header.Set("X-New", "n")
		req.Header.Add("M-New", "m2")
		req.Header["M-New"] = append([]string{"m1"}, req.Header["M-New"]...)
		want := "GET / HTTP/1.1\nHost: a\nA-Keep: k\nM-New: m1\nM-New: m2\nX-New: n\n\n"
		if got := resolveRequest(t, h, base, req); got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	})

	t.Run("host", func(t *testing.T) {
		raw := "GET / HTTP/1.1\r\nhOsT: a\r\nX: y\r\n\r\n"
		h, req, base := requestFor(t, raw)
		req.Host = "b:8080"
		want := "GET / HTTP/1.1\r\nhOsT: b:8080\r\nX: y\r\n\r\n"
		if got := resolveRequest(t, h, base, req); got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	})

	t.Run("host added where there was none", func(t *testing.T) {
		raw := "GET / HTTP/1.0\r\nX: y\r\n\r\n"
		h, req, base := requestFor(t, raw)
		req.Host = "a"
		want := "GET / HTTP/1.0\r\nHost: a\r\nX: y\r\n\r\n"
		if got := resolveRequest(t, h, base, req); got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	})

	t.Run("dial target change leaves the bytes alone", func(t *testing.T) {
		for _, raw := range []string{
			"GET /p HTTP/1.1\r\nHost: a\r\nX: y\r\n\r\n",
			"GET http://a/p HTTP/1.1\r\nHost: a\r\nX: y\r\n\r\n",
		} {
			h, req, base := requestFor(t, raw)
			req.URL.Host = "10.0.0.1:80"
			if got := resolveRequest(t, h, base, req); got != raw {
				t.Errorf("got %q, want %q", got, raw)
			}
		}
	})

	t.Run("domain change rewrites host and the authority of an absolute target", func(t *testing.T) {
		h, req, base := requestFor(t, "GET http://a/p?q HTTP/1.1\r\nHost: a\r\nX: y\r\n\r\n")
		req.Host = "b:81"
		req.URL.Host = "10.0.0.2:81"
		want := "GET http://b:81/p?q HTTP/1.1\r\nHost: b:81\r\nX: y\r\n\r\n"
		if got := resolveRequest(t, h, base, req); got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	})

	t.Run("method and path", func(t *testing.T) {
		h, req, base := requestFor(t, "GET /a%2fb?q=1 HTTP/1.1\r\nHost: a\r\n\r\n")
		if req.Method = "POST"; resolveRequest(t, h, base, req) != "POST /a%2fb?q=1 HTTP/1.1\r\nHost: a\r\n\r\n" {
			t.Errorf("method change = %q", resolveRequest(t, h, base, req))
		}
		req.URL.Path = "/c"
		if got := resolveRequest(t, h, base, req); got != "POST /c?q=1 HTTP/1.1\r\nHost: a\r\n\r\n" {
			t.Errorf("path change = %q", got)
		}
	})

	t.Run("content-length from the struct keeps the name spelling", func(t *testing.T) {
		raw := "POST / HTTP/1.1\r\nHost: a\r\ncontent-length: 5\r\nX: y\r\n\r\n"
		h, req, base := requestFor(t, raw)
		req.ContentLength = 7
		want := "POST / HTTP/1.1\r\nHost: a\r\ncontent-length: 7\r\nX: y\r\n\r\n"
		if got := resolveRequest(t, h, base, req); got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	})

	t.Run("content-length changed only in the header map", func(t *testing.T) {
		raw := "POST / HTTP/1.1\r\nHost: a\r\ncontent-length: 05\r\nX: y\r\n\r\n"
		h, req, base := requestFor(t, raw)
		req.Header.Set("Content-Length", "7")
		want := "POST / HTTP/1.1\r\nHost: a\r\ncontent-length: 7\r\nX: y\r\n\r\n"
		if got := resolveRequest(t, h, base, req); got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	})

	t.Run("chunked body replaced by a sized one", func(t *testing.T) {
		raw := "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\nX: y\r\n\r\n"
		h, req, base := requestFor(t, raw)
		req.TransferEncoding = nil
		req.ContentLength = 3
		want := "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 3\r\nX: y\r\n\r\n"
		if got := resolveRequest(t, h, base, req); got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	})

	t.Run("sized body replaced by a chunked one", func(t *testing.T) {
		raw := "POST / HTTP/1.1\r\nHost: a\r\ncontent-length: 3\r\nX: y\r\n\r\n"
		h, req, base := requestFor(t, raw)
		req.ContentLength = -1
		req.TransferEncoding = []string{"chunked"}
		want := "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\nX: y\r\n\r\n"
		if got := resolveRequest(t, h, base, req); got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	})

	t.Run("value with a line break", func(t *testing.T) {
		h, req, base := requestFor(t, "GET / HTTP/1.1\r\nHost: a\r\n\r\n")
		req.Header.Set("X-New", "a\r\nInjected: 1")
		want := "GET / HTTP/1.1\r\nHost: a\r\nX-New: a  Injected: 1\r\n\r\n"
		if got := resolveRequest(t, h, base, req); got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	})
}

func responseFor(t *testing.T, raw string) (*Head, *http.Response, *ResponseView) {
	t.Helper()
	h, start := readHead(t, raw)
	st, ok := ParseStatusLine(start)
	if !ok {
		t.Fatalf("%q is not a status line", start)
	}
	res := &http.Response{Status: st.Status, StatusCode: st.Code, Proto: st.Proto, Header: h.Header()}
	return h, res, SnapshotResponse(res)
}

func TestResolveResponse(t *testing.T) {
	untouched := []string{
		"HTTP/1.1 200 OK\r\nX-Zz: 1\r\nx-aa: 2\r\ncontent-length: 2\r\nServer:   s  \r\n\r\n",
		"HTTP/1.1  200 OK\r\nContent-Length: 2\r\n\r\n",
		"HTTP/1.1 200\r\nContent-Length: 2\r\n\r\n",
		"HTTP/1.1 200 OK\nContent-Length: 2\n\n",
		"HTTP/1.0 200 OK\r\nX-Test : a\r\nProxy-Authenticate: Basic\r\n\r\n",
	}
	for _, raw := range untouched {
		h, res, base := responseFor(t, raw)
		if got := string(ResolveResponse(h, base, res)); got != raw {
			t.Errorf("untouched response changed:\n got %q\nwant %q", got, raw)
		}
	}

	h, res, base := responseFor(t, "HTTP/1.1  200 OK\r\nX-A: 1\r\nx-b: 2\r\nContent-Length: 2\r\n\r\n")
	res.Header.Set("X-B", "3")
	res.Header.Add("X-New", "n")
	if got, want := string(ResolveResponse(h, base, res)), "HTTP/1.1  200 OK\r\nX-A: 1\r\nx-b: 3\r\nContent-Length: 2\r\nX-New: n\r\n\r\n"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}

	h, res, base = responseFor(t, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n")
	res.StatusCode = 404
	if got, want := string(ResolveResponse(h, base, res)), "HTTP/1.1 404 Not Found\r\nContent-Length: 2\r\n\r\n"; got != want {
		t.Errorf("status change: got %q, want %q", got, want)
	}

	h, res, base = responseFor(t, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 100\r\n\r\n")
	res.ContentLength = 5
	if got, want := string(ResolveResponse(h, base, res)), "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n"; got != want {
		t.Errorf("framing change: got %q, want %q", got, want)
	}

	if !strings.HasSuffix(strings.ToUpper("ok"), "OK") {
		t.Error("unreachable")
	}
}
