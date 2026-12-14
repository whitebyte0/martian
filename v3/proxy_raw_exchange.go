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
	"errors"
	"io"
	"net/http"
	"net/url"
	"sync"

	"github.com/whitebyte0/martian/v3/rawhttp"
)

// rawTarget is where requests are sent.
type rawTarget struct {
	scheme string
	addr   string // host:port to dial
	via    string // upstream proxy URL, when there is one
	key    string // identifies the connection to reuse
	// absForm tells that the request line is written in absolute-form.
	absForm bool
	// proxy is the upstream proxy to go through.
	proxy *url.URL
}

// rawExchange is one request on its way to an origin server, and the response
// it waits for.
type rawExchange struct {
	req    *http.Request
	head   *rawhttp.Head
	base   *rawhttp.RequestView
	target rawTarget
	frame  rawhttp.Frame // framing of the request as it was received
	body   *rawhttp.Body // the request body as it was received

	// newBody is a body a modifier put in place of the original one, and
	// newFrame the framing to write it with.
	newBody  io.Reader
	newFrame rawhttp.Frame
	// reframed tells that the new body is the content of the original one,
	// written with another framing.
	reframed bool

	closeAfter bool // the request asks to close the connection after the response
	upgrade    bool // the request asks to switch protocols
	upgradec   chan io.ReadWriteCloser
	tunneldone chan bool

	// wire keeps the bytes of the request as they are written to the origin,
	// for RawTap. Only the goroutine of the client connection touches it.
	wire     bytes.Buffer
	wireRoom int64 // bytes that still fit in wire
	wireOver bool  // the request is larger than what is kept of it
	// tapped tells that RawTap was told of the request, finally.
	tapped bool

	mu       sync.Mutex
	retries  int
	replay   []byte // the request as it was written, when it can be sent again
	answered bool   // the response head was read
}

// rawWire records what is written for a request, for RawTap.
type rawWire struct {
	w  io.Writer
	ex *rawExchange
}

func (r *rawWire) Write(p []byte) (int, error) {
	n, err := r.w.Write(p)
	kept := min(int64(n), r.ex.wireRoom)
	if kept > 0 {
		r.ex.wire.Write(p[:kept])
		r.ex.wireRoom -= kept
	}
	r.ex.wireOver = r.ex.wireOver || int64(n) > kept
	return n, err
}

// tap tells RawTap of the request ex.
func (p *Proxy) tap(ex *rawExchange, wire []byte, complete bool) {
	if p.RawTap != nil && len(wire) > 0 {
		p.RawTap(ex.req, wire, complete)
	}
}

// tapWritten tells RawTap of wire, the whole of a request, before any of it is
// written. A tap that keeps it then has it on record before the origin can
// answer, and before anything can go wrong with the connection.
func (p *Proxy) tapWritten(ex *rawExchange, wire []byte) {
	if p.RawTap == nil || ex.tapped {
		return
	}
	ex.tapped = true
	p.tap(ex, wire, true)
}

// tapRequest tells RawTap what was written to the origin for ex, when it was
// not told of the request yet.
func (p *Proxy) tapRequest(ex *rawExchange) {
	if p.RawTap == nil || ex == nil || ex.tapped || ex.wire.Len() == 0 {
		return
	}
	ex.tapped = true
	p.tap(ex, ex.wire.Bytes(), !ex.wireOver)
	// Let the bytes go with the exchange.
	ex.wire = bytes.Buffer{}
}

// peek tells RawTap of the bytes of ex that are kept, without that being the
// end of it: the rest of the client connection is still to be passed on.
func (p *Proxy) peek(ex *rawExchange) {
	if p.RawTap != nil && ex.wire.Len() > 0 {
		p.tap(ex, ex.wire.Bytes(), !ex.wireOver)
	}
}

// tapUnsent tells RawTap of a request the proxy did not write to an origin
// server, with the bytes it would have been written with: out is its head.
// A request whose head could not be made is not reported.
func (p *Proxy) tapUnsent(ex *rawExchange, out []byte) {
	if p.RawTap == nil || ex.tapped || len(out) == 0 {
		return
	}
	ex.tapped = true
	// As of a request that is written out, no more than the tap limit is kept.
	w := &rawTapBuffer{limit: p.rawTapLimit()}
	size := int64(len(out))
	if ex.newBody == nil && ex.body != nil {
		size += int64(ex.body.RawLen())
	}
	w.buf.Grow(int(min(size, w.limit)))
	w.Write(out)
	switch {
	case ex.newBody != nil:
		// The body a modifier put in place is written out, to be kept.
		if rawhttp.WriteBody(w, ex.newBody, ex.newFrame) == nil && ex.newFrame.Kind == rawhttp.FramingChunked {
			rawhttp.WriteTrailer(w, ex.req.Trailer)
		}
	case ex.body != nil:
		w.Write(ex.body.TakeRaw())
	}
	p.tap(ex, w.buf.Bytes(), !w.over)
}

// rawTapBuffer keeps what is written to it for RawTap, up to limit bytes. The
// write that goes past the limit keeps what fits of it and stops with
// errRawTapLimit: what comes after is not read. Only Write goes into it: a
// way around the limit must not come with the buffer.
type rawTapBuffer struct {
	buf   bytes.Buffer
	limit int64
	over  bool // more was written than fits
}

var errRawTapLimit = errors.New("martian: RawTapLimit reached")

func (w *rawTapBuffer) Write(p []byte) (int, error) {
	room := w.limit - int64(w.buf.Len())
	if int64(len(p)) <= room {
		return w.buf.Write(p)
	}
	w.over = true
	if room > 0 {
		p = p[:room]
	} else {
		p = nil
	}
	n, _ := w.buf.Write(p)
	return n, errRawTapLimit
}

// bodyAtHand reports whether the whole body of ex is here: read, or a body a
// modifier put in its place.
func bodyAtHand(ex *rawExchange) bool {
	return ex.body == nil || ex.body.Done() || ex.newBody != nil
}

func (p *Proxy) rawTapLimit() int64 {
	if p.RawTapLimit > 0 {
		return p.RawTapLimit
	}
	return defaultRawTapLimit
}

// wireWriter returns the writer the request ex is written to up with: conn,
// or one that also keeps the bytes for RawTap. head is how many bytes of the
// request were written already.
func (s *rawSession) wireWriter(up *rawUpstream, ex *rawExchange, head int) io.Writer {
	ex.wire.Reset()
	ex.wireOver = false
	if s.p.RawTap == nil || ex.tapped {
		return up.conn
	}
	ex.wireRoom = s.p.rawTapLimit()
	// What the head says of the length of the request is taken for it when
	// that is not too much to take a client's word for: what is kept is made
	// that large at once, instead of growing as the bytes come.
	if ex.frame.Kind == rawhttp.FramingLength && ex.frame.Length <= rawTrustLength {
		room := max(ex.wireRoom-int64(head), 0)
		ex.wire.Grow(head + int(min(ex.frame.Length, room)))
	}
	return &rawWire{w: up.conn, ex: ex}
}

func (ex *rawExchange) signalUpgrade(conn io.ReadWriteCloser) {
	if ex.upgradec == nil {
		return
	}
	select {
	case ex.upgradec <- conn:
	default:
	}
}

// takeReplay returns the bytes of the request for a second attempt and counts
// that attempt, or nil when there is none left.
func (ex *rawExchange) takeReplay() []byte {
	ex.mu.Lock()
	defer ex.mu.Unlock()
	if ex.retries > 0 || ex.replay == nil {
		return nil
	}
	ex.retries++
	return ex.replay
}

// keepReplay remembers the head of the request, and what was read of its body,
// for a second attempt, when that is not too much to keep.
func (ex *rawExchange) keepReplay(head []byte) {
	ex.mu.Lock()
	if len(head) <= rawMaxReplayBody {
		ex.replay = bytes.Clone(head)
	}
	ex.mu.Unlock()
}

// addReplay remembers more bytes of the request, as long as it stays small
// enough to be kept.
func (ex *rawExchange) addReplay(tail []byte) {
	ex.mu.Lock()
	defer ex.mu.Unlock()
	if ex.replay == nil || len(ex.replay)+len(tail) > rawMaxReplayBody {
		ex.replay = nil
		return
	}
	ex.replay = append(ex.replay, tail...)
}

func (ex *rawExchange) dropReplay() {
	ex.mu.Lock()
	ex.replay = nil
	ex.mu.Unlock()
}

// firstRetry counts an attempt to send the request again and reports whether
// it is the first one.
func (ex *rawExchange) firstRetry() bool {
	ex.mu.Lock()
	defer ex.mu.Unlock()
	if ex.retries > 0 {
		return false
	}
	ex.retries++
	return true
}

// replayable reports whether the request may be sent a second time.
func (ex *rawExchange) replayable() bool {
	switch ex.req.Method {
	case http.MethodGet, http.MethodHead, http.MethodOptions, http.MethodTrace:
		return true
	}
	return ex.head.Header().Get("Idempotency-Key") != ""
}
