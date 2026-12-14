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
	"bufio"
	"bytes"
	"io"
	"net/http"
	"strings"
	"testing"
)

func readHead(t *testing.T, in string) (*Head, []byte) {
	t.Helper()
	br := bufio.NewReader(strings.NewReader(in))
	start, term, err := Line(br)
	if err != nil {
		t.Fatalf("Line: %v", err)
	}
	h, err := ReadHead(br, start, term, 1<<20)
	if err != nil {
		t.Fatalf("ReadHead: %v", err)
	}
	return h, start
}

func TestReadHeadKeepsExactBytes(t *testing.T) {
	tests := []struct {
		name string
		in   string
	}{
		{"crlf", "GET / HTTP/1.1\r\nHost: a\r\nX-B:  1 \r\n\r\n"},
		{"bare lf", "GET / HTTP/1.1\nHost: a\nX-B: 1\n\n"},
		{"mixed terminators", "GET / HTTP/1.1\r\nHost: a\nX-B: 1\r\n\n"},
		{"folded", "GET / HTTP/1.1\r\nHost: a\r\nX-Long: p1\r\n  p2\r\n\t p3\r\nX-After: y\r\n\r\n"},
		{"no colon", "GET / HTTP/1.1\r\nHost: a\r\nno colon here\r\nX-After: y\r\n\r\n"},
		{"space before colon", "GET / HTTP/1.1\r\nHost : a\r\nContent-Length : 5\r\n\r\n"},
		{"nul and control bytes", "GET / HTTP/1.1\r\nX-A: a\x00b\x01\x7f\r\n\r\n"},
		{"empty name", "GET / HTTP/1.1\r\n: v\r\n\r\n"},
		{"duplicate names", "GET / HTTP/1.1\r\nX-A: 1\r\nX-B: 2\r\nX-A: 3\r\nx-a: 4\r\n\r\n"},
		{"no headers", "POST /x HTTP/1.0\r\n\r\n"},
		{"leading blank line is a header", "GET / HTTP/1.1\r\n \r\nHost: a\r\n\r\n"},
		{"long line", "GET / HTTP/1.1\r\nX-Long: " + strings.Repeat("a", 20_000) + "\r\n\r\n"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			h, _ := readHead(t, tc.in)
			if string(h.Raw) != tc.in {
				t.Errorf("Raw does not match the input:\n got %q\nwant %q", h.Raw, tc.in)
			}
		})
	}
}

func TestHeadHeader(t *testing.T) {
	h, start := readHead(t, "GET /p?q HTTP/1.1\r\nhOsT: a\r\ncontent-length: 05\r\nX-Long: p1\r\n  p2\r\nX-A: 1\r\nno colon\r\nX-Test : v\r\nx-a: 2\r\n\r\n")
	if string(start) != "GET /p?q HTTP/1.1" || string(h.Term) != "\r\n" || string(h.End) != "\r\n" {
		t.Fatalf("start line = %q, term = %q, end = %q", start, h.Term, h.End)
	}
	want := http.Header{
		"Host":           {"a"},
		"Content-Length": {"05"},
		"X-Long":         {"p1 p2"},
		"X-A":            {"1", "2"},
		"X-Test ":        {"v"},
	}
	got := h.Header()
	if len(got) != len(want) {
		t.Fatalf("Header() = %v, want %v", got, want)
	}
	for k, vv := range want {
		if !equalStrings(got[k], vv) {
			t.Errorf("Header()[%q] = %q, want %q", k, got[k], vv)
		}
	}
	if n := len(h.FieldsWith("X-A")); n != 2 {
		t.Errorf("two X-A fields expected, got %d", n)
	}
}

func TestReadHeadTruncated(t *testing.T) {
	for _, in := range []string{"GET / HTTP/1.1\r\nHost: a", "GET / HTTP/1.1\r\nHost: a\r\n", "GET / HTTP/1.1\r\nHost: a\r\n\r"} {
		br := bufio.NewReader(strings.NewReader(in))
		start, term, err := Line(br)
		if err != nil {
			t.Fatalf("Line: %v", err)
		}
		if _, err := ReadHead(br, start, term, 1<<20); err != io.ErrUnexpectedEOF {
			t.Errorf("ReadHead(%q) error = %v, want io.ErrUnexpectedEOF", in, err)
		}
	}
}

func TestReadHeadTooLarge(t *testing.T) {
	br := bufio.NewReader(strings.NewReader("GET / HTTP/1.1\r\nHost: a\r\n\r\n"))
	start, term, _ := Line(br)
	if _, err := ReadHead(br, start, term, 20); err != ErrTooLarge {
		t.Errorf("error = %v, want ErrTooLarge", err)
	}
}

func TestStartLineParsing(t *testing.T) {
	ok := []string{
		"GET / HTTP/1.1", "POST /a%2fb?x=1#f HTTP/1.0", "OPTIONS * HTTP/1.1",
		"GET http://h/p HTTP/1.1", "CONNECT h:443 HTTP/1.1",
	}
	for _, l := range ok {
		if _, valid := ParseRequestLine([]byte(l)); !valid {
			t.Errorf("ParseRequestLine(%q) = false, want true", l)
		}
	}
	bad := []string{"SMUGGLED", "SMUGGLED\r", "0", "GET /", "GET / HTTP/x.1", "GET /a b HTTP/1.1", "GE(T / HTTP/1.1", ""}
	for _, l := range bad {
		if _, valid := ParseRequestLine([]byte(l)); valid {
			t.Errorf("ParseRequestLine(%q) = true, want false", l)
		}
	}

	st, valid := ParseStatusLine([]byte("HTTP/1.1  200 OK"))
	if !valid || st.Proto != "HTTP/1.1" || st.Code != 200 || st.Status != "200 OK" {
		t.Errorf("ParseStatusLine(double space) = %+v, %v", st, valid)
	}
	if st, valid := ParseStatusLine([]byte("HTTP/1.1 200")); !valid || st.Status != "200" {
		t.Errorf("ParseStatusLine(no reason) = %+v, %v", st, valid)
	}
	for _, l := range []string{"HTTP/1.1 200\tOK", "HTTP/1.1 20 OK", "HTTP/1.1 abc OK", "HTTP1.1 200 OK", "hello"} {
		if _, valid := ParseStatusLine([]byte(l)); valid {
			t.Errorf("ParseStatusLine(%q) = true, want false", l)
		}
	}
}

func headFor(t *testing.T, in string) *Head {
	t.Helper()
	h, _ := readHead(t, in)
	return h
}

func TestRequestFrame(t *testing.T) {
	tests := []struct {
		head string
		kind Framing
		n    int64
		cl   int64
	}{
		{"GET / HTTP/1.1\r\n\r\n", FramingNone, 0, -1},
		{"POST / HTTP/1.1\r\nContent-Length: 5\r\n\r\n", FramingLength, 5, 5},
		{"POST / HTTP/1.1\r\nContent-Length: 05\r\n\r\n", FramingLength, 5, 5},
		{"POST / HTTP/1.1\r\nContent-Length: 5\r\nContent-Length: 5\r\n\r\n", FramingLength, 5, 5},
		{"POST / HTTP/1.1\r\nContent-Length: 5, 5\r\n\r\n", FramingLength, 5, 5},
		{"POST / HTTP/1.1\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\n", FramingUnknown, 0, -1},
		{"POST / HTTP/1.1\r\nContent-Length: +5\r\n\r\n", FramingUnknown, 0, -1},
		{"POST / HTTP/1.1\r\nContent-Length:\r\n\r\n", FramingUnknown, 0, -1},
		{"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n", FramingChunked, 0, -1},
		{"POST / HTTP/1.1\r\nTransfer-Encoding: CHUNKED\r\n\r\n", FramingChunked, 0, -1},
		{"POST / HTTP/1.1\r\nTransfer-Encoding: gzip, chunked\r\n\r\n", FramingChunked, 0, -1},
		{"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\nContent-Length: 13\r\n\r\n", FramingChunked, 0, 13},
		{"POST / HTTP/1.1\r\nTransfer-Encoding: xchunked\r\n\r\n", FramingUnknown, 0, -1},
		{"POST / HTTP/1.1\r\nTransfer-Encoding: identity\r\nContent-Length: 5\r\n\r\n", FramingUnknown, 0, 5},
		{"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n", FramingChunked, 0, -1},
		{"POST / HTTP/1.0\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n", FramingLength, 5, 5},
		{"POST / HTTP/1.0\r\nTransfer-Encoding: chunked\r\n\r\n", FramingUnknown, 0, -1},
	}
	for _, tc := range tests {
		h := headFor(t, tc.head)
		major, minor, _ := http.ParseHTTPVersion(string(h.Start[len(h.Start)-8:]))
		if f := RequestFrame(h, major, minor); f.Kind != tc.kind || f.Length != tc.n || f.ContentLength != tc.cl {
			t.Errorf("RequestFrame(%q) = %+v, want kind %v length %d cl %d", tc.head, f, tc.kind, tc.n, tc.cl)
		}
	}
}

func TestResponseFrame(t *testing.T) {
	tests := []struct {
		head, method string
		status       int
		kind         Framing
		n            int64
	}{
		{"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n", "GET", 200, FramingLength, 2},
		{"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 100\r\n\r\n", "GET", 200, FramingChunked, 0},
		{"HTTP/1.1 200 OK\r\nTransfer-Encoding: identity\r\nContent-Length: 2\r\n\r\n", "GET", 200, FramingUnknown, 0},
		{"HTTP/1.1 200 OK\r\n\r\n", "GET", 200, FramingUntilClose, 0},
		{"HTTP/1.0 200 OK\r\n\r\n", "GET", 200, FramingUntilClose, 0},
		{"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n", "HEAD", 200, FramingNone, 0},
		{"HTTP/1.1 204 No Content\r\nContent-Length: 2\r\n\r\n", "GET", 204, FramingNone, 0},
		{"HTTP/1.1 304 Not Modified\r\nContent-Length: 2\r\n\r\n", "GET", 304, FramingNone, 0},
	}
	for _, tc := range tests {
		h := headFor(t, tc.head)
		if f := ResponseFrame(h, 1, 1, tc.method, tc.status); f.Kind != tc.kind || f.Length != tc.n {
			t.Errorf("ResponseFrame(%q, %s) = %+v, want kind %v length %d", tc.head, tc.method, f, tc.kind, tc.n)
		}
	}
}

func TestBody(t *testing.T) {
	t.Run("length", func(t *testing.T) {
		b := NewBody(bufio.NewReader(strings.NewReader("hello")), Frame{Kind: FramingLength, Length: 5})
		got, err := io.ReadAll(b)
		if err != nil || string(got) != "hello" || !b.Done() {
			t.Fatalf("ReadAll = %q, %v, done %v", got, err, b.Done())
		}
		if raw := b.TakeRaw(); string(raw) != "hello" {
			t.Errorf("raw = %q", raw)
		}
	})

	t.Run("chunked with extensions and trailer", func(t *testing.T) {
		in := "A;ext=1\r\n0123456789\r\n0\r\nX-T: v\r\n\r\n"
		b := NewBody(bufio.NewReader(strings.NewReader(in)), Frame{Kind: FramingChunked})
		got, err := io.ReadAll(b)
		if err != nil || string(got) != "0123456789" || !b.Done() {
			t.Fatalf("ReadAll = %q, %v, done %v", got, err, b.Done())
		}
		if b.Trailer().Get("X-T") != "v" {
			t.Errorf("trailer = %v", b.Trailer())
		}
		if raw := b.TakeRaw(); string(raw) != in {
			t.Errorf("raw = %q, want %q", raw, in)
		}
	})

	t.Run("pump writes exactly the bytes", func(t *testing.T) {
		in := "1\r\nA\r\n2;ext\r\nBC\r\n0\r\n\r\n"
		b := NewBody(bufio.NewReader(strings.NewReader(in)), Frame{Kind: FramingChunked})
		var out bytes.Buffer
		if err := b.Pump(&out); err != nil {
			t.Fatalf("Pump: %v", err)
		}
		if out.String() != in {
			t.Errorf("pumped %q, want %q", out.String(), in)
		}
	})

	t.Run("read by a modifier then pumped", func(t *testing.T) {
		in := "3\r\nabc\r\n0\r\n\r\n"
		b := NewBody(bufio.NewReader(strings.NewReader(in)), Frame{Kind: FramingChunked})
		if got, err := io.ReadAll(b); err != nil || string(got) != "abc" {
			t.Fatalf("ReadAll = %q, %v", got, err)
		}
		if d := string(b.Decoded()); d != "abc" {
			t.Errorf("Decoded = %q", d)
		}
		var out bytes.Buffer
		if err := b.Pump(&out); err != nil {
			t.Fatalf("Pump: %v", err)
		}
		if out.String() != in {
			t.Errorf("pumped %q, want %q", out.String(), in)
		}
	})

	t.Run("bare lf chunk lines", func(t *testing.T) {
		in := "5\nhello\n0\n\n"
		b := NewBody(bufio.NewReader(strings.NewReader(in)), Frame{Kind: FramingChunked})
		got, err := io.ReadAll(b)
		if err != nil || string(got) != "hello" {
			t.Fatalf("ReadAll = %q, %v", got, err)
		}
	})

	t.Run("malformed chunk size", func(t *testing.T) {
		in := "zz\r\nabc"
		b := NewBody(bufio.NewReader(strings.NewReader(in)), Frame{Kind: FramingChunked})
		if _, err := b.Read(make([]byte, 8)); err != ErrMalformedChunk {
			t.Fatalf("Read error = %v, want ErrMalformedChunk", err)
		}
		if b.Done() {
			t.Error("body reported done after a malformed chunk")
		}
		var out bytes.Buffer
		if err := b.Pump(&out); err == nil || out.String() != "zz\r\n" {
			t.Errorf("Pump = %v, wrote %q; want an error and the bytes read so far", err, out.String())
		}
	})

	t.Run("truncated length", func(t *testing.T) {
		b := NewBody(bufio.NewReader(strings.NewReader("abc")), Frame{Kind: FramingLength, Length: 5})
		got, err := io.ReadAll(b)
		if err != io.ErrUnexpectedEOF || string(got) != "abc" || b.Done() {
			t.Fatalf("ReadAll = %q, %v, done %v", got, err, b.Done())
		}
	})

	t.Run("until close", func(t *testing.T) {
		b := NewBody(bufio.NewReader(strings.NewReader("abc")), Frame{Kind: FramingUntilClose})
		got, err := io.ReadAll(b)
		if err != nil || string(got) != "abc" || !b.Done() {
			t.Fatalf("ReadAll = %q, %v, done %v", got, err, b.Done())
		}
	})

	t.Run("no body", func(t *testing.T) {
		b := NewBody(bufio.NewReader(strings.NewReader("")), Frame{})
		if _, err := b.Read(make([]byte, 4)); err != io.EOF {
			t.Fatalf("Read error = %v, want io.EOF", err)
		}
	})
}

func TestWriteBody(t *testing.T) {
	var out bytes.Buffer
	if err := WriteBody(&out, strings.NewReader("hello"), Frame{Kind: FramingLength, Length: 5}); err != nil || out.String() != "hello" {
		t.Errorf("length: %q, %v", out.String(), err)
	}
	out.Reset()
	if err := WriteBody(&out, strings.NewReader("hello"), Frame{Kind: FramingLength, Length: 3}); err != nil || out.String() != "hel" {
		t.Errorf("length with a longer body: %q, %v", out.String(), err)
	}
	out.Reset()
	if err := WriteBody(&out, strings.NewReader("hello"), Frame{Kind: FramingLength, Length: 9}); err == nil {
		t.Error("length with a shorter body: no error")
	}
	out.Reset()
	if err := WriteBody(&out, strings.NewReader("hello"), Frame{Kind: FramingChunked}); err != nil || out.String() != "5\r\nhello\r\n0\r\n" {
		t.Errorf("chunked: %q, %v", out.String(), err)
	}
	if err := WriteTrailer(&out, http.Header{"X-T": {"v"}}); err != nil || !strings.HasSuffix(out.String(), "X-T: v\r\n\r\n") {
		t.Errorf("trailer: %q, %v", out.String(), err)
	}
}
