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
	"errors"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
)

// RequestView is a snapshot of the fields of an *http.Request that decide its
// bytes on the wire. Take it with SnapshotRequest before modifiers run;
// ResolveRequest then keeps every header line that was not touched.
type RequestView struct {
	Method           string
	RequestURI       string
	Proto            string
	ProtoMajor       int
	ProtoMinor       int
	URL              url.URL
	Host             string
	Header           http.Header
	ContentLength    int64
	TransferEncoding []string
}

// SnapshotRequest returns a snapshot of the request.
func SnapshotRequest(req *http.Request) *RequestView {
	v := &RequestView{
		Method:           req.Method,
		RequestURI:       req.RequestURI,
		Proto:            req.Proto,
		ProtoMajor:       req.ProtoMajor,
		ProtoMinor:       req.ProtoMinor,
		Host:             req.Host,
		Header:           req.Header.Clone(),
		ContentLength:    req.ContentLength,
		TransferEncoding: cloneStrings(req.TransferEncoding),
	}
	if req.URL != nil {
		v.URL = *req.URL
	}
	return v
}

// ResponseView is a snapshot of the fields of an *http.Response that decide
// its bytes on the wire. See RequestView.
type ResponseView struct {
	StatusCode       int
	Status           string
	Proto            string
	Header           http.Header
	ContentLength    int64
	TransferEncoding []string
}

// SnapshotResponse returns a snapshot of the response.
func SnapshotResponse(res *http.Response) *ResponseView {
	return &ResponseView{
		StatusCode:       res.StatusCode,
		Status:           res.Status,
		Proto:            res.Proto,
		Header:           res.Header.Clone(),
		ContentLength:    res.ContentLength,
		TransferEncoding: cloneStrings(res.TransferEncoding),
	}
}

func cloneStrings(s []string) []string {
	if s == nil {
		return nil
	}
	return append([]string(nil), s...)
}

// ResolveRequest returns the bytes of the request head to send. Every start
// line token and header line that is still the same as in base is written,
// at its position, exactly as it was received. What changed is written in
// place of the original and with its name spelling.
func ResolveRequest(h *Head, base *RequestView, req *http.Request) ([]byte, error) {
	return resolveHead(h, base, req, false)
}

// ResolveRequestOriginForm does what ResolveRequest does, with one
// difference: a request line in absolute-form, as clients send them to
// proxies, is written in origin-form, with only what follows the authority,
// the way a client sends it to an origin server.
func ResolveRequestOriginForm(h *Head, base *RequestView, req *http.Request) ([]byte, error) {
	return resolveHead(h, base, req, true)
}

func resolveHead(h *Head, base *RequestView, req *http.Request, originForm bool) ([]byte, error) {
	if req.URL == nil {
		return nil, errors.New("rawhttp: request has no URL")
	}
	w := newHeadWriter(h, base.Header, req.Header)
	w.managedHost = true

	target, err := requestTarget(base, req, originForm)
	if err != nil {
		return nil, err
	}
	start := h.Start
	if req.Method != base.Method || req.Proto != base.Proto || target != base.RequestURI {
		start = []byte(req.Method + " " + target + " " + req.Proto)
	}

	// Host is not part of the header map: it follows req.Host.
	switch {
	case req.Host == base.Host:
		w.keep["Host"] = true
	case len(h.FieldsWith("Host")) > 0:
		w.plan["Host"] = []headLine{{text: fieldLine(h.FieldsWith("Host")[0].Name, req.Host)}}
	default:
		w.first = append(w.first, fieldLine([]byte("Host"), req.Host))
	}

	w.planFraming(base.Header, req.Header,
		StructFrame(base.ContentLength, base.TransferEncoding),
		StructFrame(req.ContentLength, req.TransferEncoding))
	return w.resolve(start), nil
}

// requestTarget returns the request target to write for req. The target is
// only rewritten when the part after the authority changed, or when the
// authority of an absolute-form target changed. A change of the dial target
// alone leaves it alone. In originForm an absolute-form target is written
// with only what follows its authority.
func requestTarget(base *RequestView, req *http.Request, originForm bool) (string, error) {
	absolute := isAbsoluteForm(base.RequestURI)
	authority := req.Host != base.Host || req.URL.Scheme != base.URL.Scheme
	if !urlRestChanged(&base.URL, req.URL) {
		switch {
		case !absolute, !originForm && !authority:
			return base.RequestURI, nil
		case originForm:
			return originFormTarget(base.RequestURI), nil
		}
	}
	target := req.URL.RequestURI()
	if absolute && !originForm && req.URL.Scheme != "" {
		host := req.Host
		if host == "" {
			host = req.URL.Host
		}
		if host == "" {
			return "", errors.New("rawhttp: request has no host")
		}
		target = req.URL.Scheme + "://" + host + target
	}
	if strings.ContainsAny(target, " \r\n") {
		return "", errors.New("rawhttp: cannot write request target")
	}
	return target, nil
}

// originFormTarget cuts the authority off an absolute-form request target.
// What is left is written as it was.
func originFormTarget(target string) string {
	rest := target[strings.Index(target, "://")+3:]
	i := strings.IndexAny(rest, "/?")
	if i < 0 {
		return "/"
	}
	if rest[i] == '?' {
		return "/" + rest[i:]
	}
	return rest[i:]
}

func isAbsoluteForm(target string) bool {
	i := strings.Index(target, "://")
	if i <= 0 {
		return false
	}
	for j := 0; j < i; j++ {
		if !isTchar(target[j]) {
			return false
		}
	}
	return true
}

func urlRestChanged(a, b *url.URL) bool {
	return a.Path != b.Path || a.RawPath != b.RawPath || a.RawQuery != b.RawQuery || a.ForceQuery != b.ForceQuery ||
		a.Opaque != b.Opaque || a.Fragment != b.Fragment || a.RawFragment != b.RawFragment
}

// ResolveResponse returns the bytes of the response head to send. See
// ResolveRequest.
func ResolveResponse(h *Head, base *ResponseView, res *http.Response) []byte {
	w := newHeadWriter(h, base.Header, res.Header)

	start := h.Start
	if res.StatusCode != base.StatusCode || res.Status != base.Status || res.Proto != base.Proto {
		start = []byte(res.Proto + " " + strconv.Itoa(res.StatusCode) + " " + reasonPhrase(res, base))
	}

	w.planFraming(base.Header, res.Header,
		StructFrame(base.ContentLength, base.TransferEncoding),
		StructFrame(res.ContentLength, res.TransferEncoding))
	return w.resolve(start)
}

// reasonPhrase returns the reason to write after the status code. It is taken
// from res.Status when that was changed, and from the status code otherwise,
// so that a modifier that only sets StatusCode does not repeat the old reason.
func reasonPhrase(res *http.Response, base *ResponseView) string {
	reason := strings.TrimPrefix(res.Status, strconv.Itoa(res.StatusCode)+" ")
	if res.Status == base.Status && res.StatusCode != base.StatusCode {
		reason = http.StatusText(res.StatusCode)
	}
	if reason == "" && res.Status != base.Status {
		reason = "status code " + strconv.Itoa(res.StatusCode)
	}
	return reason
}

var framingKeys = []string{"Content-Length", "Transfer-Encoding"}

type headLine struct {
	text []byte
}

// headWriter writes a head from its raw lines, replacing only what changed
// between the original header map and the current one.
type headWriter struct {
	h    *Head
	orig http.Header
	now  http.Header
	// plan holds, per key, the lines to write in place of the original ones.
	// A nil entry drops the key.
	plan map[string][]headLine
	// keep holds the keys whose original lines stay.
	keep        map[string]bool
	managedHost bool
	first       [][]byte // Host line to write before the header fields
	seen        map[string]int
	out         bytes.Buffer
}

func newHeadWriter(h *Head, orig, now http.Header) *headWriter {
	return &headWriter{
		h:    h,
		orig: orig,
		now:  now,
		plan: make(map[string][]headLine),
		keep: make(map[string]bool),
		seen: make(map[string]int),
	}
}

// planFraming decides what happens to the Content-Length and Transfer-
// Encoding lines. They follow the struct fields when those changed, the
// header map when only the map changed, and stay as they were otherwise.
func (w *headWriter) planFraming(base, now http.Header, baseFrame, frame Frame) {
	same := baseFrame.Kind == frame.Kind && baseFrame.Length == frame.Length &&
		equalStrings(baseFrame.TransferEncoding, frame.TransferEncoding)
	for _, key := range framingKeys {
		switch {
		case !same:
			if line, emit := framingLine(key, frame, w.h); emit {
				w.plan[key] = []headLine{{text: line}}
			} else {
				w.plan[key] = nil
			}
		case equalStrings(base[key], now[key]):
			w.keep[key] = true
		}
	}
}

// framingLine returns the line a framing header takes from the struct.
func framingLine(key string, frame Frame, h *Head) ([]byte, bool) {
	switch {
	case key == "Transfer-Encoding" && frame.Kind == FramingChunked:
		return fieldLine(spelling(h, key), "chunked"), true
	case key == "Transfer-Encoding" && frame.Kind == FramingUnknown:
		return fieldLine(spelling(h, key), strings.Join(frame.TransferEncoding, ", ")), true
	case key == "Content-Length" && frame.Kind == FramingLength:
		return fieldLine(spelling(h, key), strconv.FormatInt(frame.Length, 10)), true
	}
	return nil, false
}

func (w *headWriter) resolve(start []byte) []byte {
	w.out.Write(start)
	w.out.Write(w.h.Term)

	// A framing header that the original did not have goes where net/http
	// writes it: right after Host, or first when there is no Host.
	var framing [][]byte
	for _, key := range framingKeys {
		if lines, ok := w.plan[key]; ok && len(w.h.FieldsWith(key)) == 0 {
			for _, l := range lines {
				framing = append(framing, l.text)
			}
		}
	}
	writeFraming := func() {
		for _, l := range framing {
			w.writeLine(l)
		}
		framing = nil
	}
	for _, l := range w.first {
		w.writeLine(l)
		writeFraming()
	}
	if !w.managedHost || len(w.h.FieldsWith("Host")) == 0 {
		writeFraming()
	}

	hostWritten := false
	afterLine := func(key string) {
		if w.managedHost && key == "Host" && !hostWritten {
			hostWritten = true
			writeFraming()
		}
	}

	for i := range w.h.Fields {
		f := &w.h.Fields[i]
		if f.Malformed {
			w.writeField(f)
			continue
		}
		key := http.CanonicalHeaderKey(string(f.Name))
		if lines, ok := w.plan[key]; ok {
			if w.seen[key] == 0 {
				for _, l := range lines {
					w.writeLine(l.text)
				}
			}
			w.seen[key]++
			afterLine(key)
			continue
		}
		if w.keep[key] {
			w.writeField(f)
			afterLine(key)
			continue
		}
		ov, oOK := w.orig[key]
		nv, nOK := w.now[key]
		if !oOK || (nOK && equalStrings(ov, nv)) {
			w.writeField(f)
			afterLine(key)
			continue
		}
		if !nOK {
			continue
		}
		w.writeValueChanged(key, f, ov, nv)
	}
	w.writeNew()
	w.out.Write(w.h.End)
	return w.out.Bytes()
}

// writeValueChanged writes the line of a field whose key changed. A value
// that is still the original value at the same position keeps its line; the
// others are replaced one by one, and values beyond the original lines are
// written after the last one.
func (w *headWriter) writeValueChanged(key string, f *Field, ov, nv []string) {
	fs := w.h.FieldsWith(key)
	i := w.seen[key]
	w.seen[key] = i + 1
	switch {
	case i < len(nv) && i < len(ov) && nv[i] == ov[i]:
		w.writeField(f)
	case i < len(nv):
		w.writeLine(fieldLine(f.Name, nv[i]))
	}
	if i == len(fs)-1 {
		for j := i + 1; j < len(nv); j++ {
			w.writeLine(fieldLine(fs[len(fs)-1].Name, nv[j]))
		}
	}
}

// writeNew appends the header keys that were added, in key order.
func (w *headWriter) writeNew() {
	var keys []string
	for k, vv := range w.now {
		_, old := w.orig[k]
		_, planned := w.plan[k]
		if old || planned || w.keep[k] || len(vv) == 0 || (k == "Host" && w.managedHost) {
			continue
		}
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		for _, v := range w.now[k] {
			w.writeLine(fieldLine([]byte(k), v))
		}
	}
}

func (w *headWriter) writeField(f *Field) {
	w.out.Write(f.Line)
	w.out.Write(f.Term)
}

func (w *headWriter) writeLine(line []byte) {
	w.out.Write(line)
	w.out.Write(w.h.Term)
}

func fieldLine(name []byte, value string) []byte {
	line := make([]byte, 0, len(name)+2+len(value))
	line = append(line, name...)
	line = append(line, ": "...)
	return append(line, sanitizeValue(value)...)
}

// spelling returns the name to write a framing header with: the spelling of
// its original line when there is one.
func spelling(h *Head, key string) []byte {
	if fs := h.FieldsWith(key); len(fs) > 0 {
		return fs[0].Name
	}
	return []byte(key)
}

func sanitizeValue(v string) string {
	if strings.ContainsAny(v, "\r\n") {
		v = strings.Map(func(r rune) rune {
			if r == '\r' || r == '\n' {
				return ' '
			}
			return r
		}, v)
	}
	return strings.Trim(v, " \t")
}
