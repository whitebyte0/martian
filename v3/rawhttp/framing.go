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
	"bytes"
	"net/http"
	"strconv"
	"strings"
)

// RequestLine is a parsed request line.
type RequestLine struct {
	Method string
	Target string
	Proto  string
}

// ParseRequestLine parses a request line. It reports false unless the line is
// exactly "method SP request-target SP HTTP-version" with a token method.
func ParseRequestLine(b []byte) (RequestLine, bool) {
	method, rest, ok := bytes.Cut(b, []byte(" "))
	if !ok || !validMethod(method) {
		return RequestLine{}, false
	}
	target, proto, ok := bytes.Cut(rest, []byte(" "))
	if !ok || len(target) == 0 || !validVersion(proto) {
		return RequestLine{}, false
	}
	return RequestLine{Method: string(method), Target: string(target), Proto: string(proto)}, true
}

// StatusLine is a parsed status line.
type StatusLine struct {
	Proto string
	Code  int
	// Status is the status code followed by the reason phrase, the way
	// net/http stores it in http.Response.Status.
	Status string
}

// ParseStatusLine parses a status line. It reports false unless the line is
// "HTTP-version SP status-code [SP reason]" with a three-digit status code.
func ParseStatusLine(b []byte) (StatusLine, bool) {
	proto, rest, ok := bytes.Cut(b, []byte(" "))
	if !ok || !validVersion(proto) {
		return StatusLine{}, false
	}
	rest = bytes.TrimLeft(rest, " ")
	code, _, _ := bytes.Cut(rest, []byte(" "))
	if len(code) != 3 {
		return StatusLine{}, false
	}
	n, err := strconv.Atoi(string(code))
	if err != nil || n < 0 {
		return StatusLine{}, false
	}
	return StatusLine{Proto: string(proto), Code: n, Status: string(rest)}, true
}

func validMethod(b []byte) bool {
	for _, c := range b {
		if !isTchar(c) {
			return false
		}
	}
	return len(b) > 0
}

func isTchar(c byte) bool {
	return c == '!' || c == '#' || c == '$' || c == '%' || c == '&' || c == '\'' || c == '*' || c == '+' || c == '-' || c == '.' ||
		c == '^' || c == '_' || c == '`' || c == '|' || c == '~' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

func validVersion(b []byte) bool {
	return len(b) == 8 && string(b[:5]) == "HTTP/" && b[5] >= '0' && b[5] <= '9' && b[6] == '.' && b[7] >= '0' && b[7] <= '9'
}

// Framing says where the body of a message ends.
type Framing int

const (
	// FramingNone means the message has no body.
	FramingNone Framing = iota
	// FramingLength means the body is exactly Length bytes long.
	FramingLength
	// FramingChunked means the body uses the chunked transfer coding.
	FramingChunked
	// FramingUntilClose means the body ends when the peer closes the connection.
	FramingUntilClose
	// FramingUnknown means the framing headers do not define where the body
	// ends.
	FramingUnknown
)

func (f Framing) String() string {
	switch f {
	case FramingNone:
		return "none"
	case FramingLength:
		return "length"
	case FramingChunked:
		return "chunked"
	case FramingUntilClose:
		return "until close"
	default:
		return "unknown"
	}
}

// Frame describes the body framing of a message. It is only used to find
// message boundaries; the bytes of a message are never rewritten from it.
type Frame struct {
	Kind Framing
	// Length is the Content-Length of a FramingLength body.
	Length int64
	// TransferEncoding lists the transfer-coding tokens of the message, in
	// order.
	TransferEncoding []string
	// ContentLength is the declared Content-Length when every Content-Length
	// field agrees and is valid, and -1 otherwise.
	ContentLength int64
}

// RequestFrame determines the framing of a request body. When several
// readings are possible the one of RFC 9112 is used: a chunked coding wins
// over Content-Length. FramingUnknown is returned when the headers cannot be
// relied on at all, such as conflicting Content-Length values or a
// Transfer-Encoding that does not end in chunked.
func RequestFrame(h *Head, major, minor int) Frame {
	f := Frame{ContentLength: -1}
	cl, clOK, clPresent := contentLength(h)
	if clOK {
		f.ContentLength = cl
	}
	if te := tokens(h, "Transfer-Encoding"); len(te) > 0 {
		f.TransferEncoding = te
		if major == 1 && minor == 0 {
			// Chunked coding is not defined for HTTP/1.0: only a usable
			// Content-Length is followed.
			if clOK {
				f.Kind, f.Length = FramingLength, cl
			} else {
				f.Kind = FramingUnknown
			}
			return f
		}
		if strings.EqualFold(te[len(te)-1], "chunked") {
			f.Kind = FramingChunked
		} else {
			f.Kind = FramingUnknown
		}
		return f
	}
	if clOK {
		f.Kind, f.Length = FramingLength, cl
	} else if clPresent {
		f.Kind = FramingUnknown
	}
	return f
}

// ResponseFrame determines the framing of the response with the given status
// code to a request with the given method.
func ResponseFrame(h *Head, major, minor int, requestMethod string, status int) Frame {
	f := Frame{ContentLength: -1}
	cl, clOK, clPresent := contentLength(h)
	if clOK {
		f.ContentLength = cl
	}
	if requestMethod == http.MethodHead || !bodyAllowed(status) {
		return f
	}
	if te := tokens(h, "Transfer-Encoding"); len(te) > 0 {
		f.TransferEncoding = te
		// Chunked coding is not defined for HTTP/1.0.
		if strings.EqualFold(te[len(te)-1], "chunked") && !(major == 1 && minor == 0) {
			f.Kind = FramingChunked
		} else {
			f.Kind = FramingUnknown
		}
		return f
	}
	switch {
	case clOK:
		f.Kind, f.Length = FramingLength, cl
	case clPresent:
		f.Kind = FramingUnknown
	default:
		f.Kind = FramingUntilClose
	}
	return f
}

func bodyAllowed(status int) bool {
	return status/100 != 1 && status != http.StatusNoContent && status != http.StatusNotModified
}

// tokens returns the comma-separated tokens of all the fields named name.
func tokens(h *Head, name string) []string {
	var out []string
	for _, v := range h.Header()[name] {
		for _, t := range strings.Split(v, ",") {
			if t = strings.Trim(t, " \t"); t != "" {
				out = append(out, t)
			}
		}
	}
	return out
}

// contentLength parses the Content-Length fields. ok is false when a value is
// not a non-negative decimal integer or when the values disagree.
func contentLength(h *Head) (n int64, ok, present bool) {
	vs := h.Header()["Content-Length"]
	if len(vs) == 0 {
		return -1, false, false
	}
	n = -1
	for _, v := range vs {
		for _, t := range strings.Split(v, ",") {
			c, err := strconv.ParseUint(strings.Trim(t, " \t"), 10, 63)
			if err != nil {
				return -1, false, true
			}
			if n < 0 {
				n = int64(c)
			} else if int64(c) != n {
				return -1, false, true
			}
		}
	}
	return n, true, true
}
