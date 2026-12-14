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
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/whitebyte0/martian/v3/log"
	"github.com/whitebyte0/martian/v3/nosigpipe"
	"github.com/whitebyte0/martian/v3/proxyutil"
	"github.com/whitebyte0/martian/v3/rawhttp"
)

// RawDialFunc dials an origin server for a proxy with RawHTTP set.
type RawDialFunc func(ctx context.Context, network, addr, scheme string) (net.Conn, error)

const (
	defaultRawGracePeriod = 500 * time.Millisecond
	rawPollInterval       = 250 * time.Millisecond
	defaultRawCloseDelay  = 30 * time.Second
	rawMaxHead            = 10 << 20
	rawDialTimeout        = 30 * time.Second
	rawMaxReplayBody      = 8 << 20
	defaultRawTapLimit    = 32 << 20
	// rawTrustLength is the greatest Content-Length of a request that is
	// taken for its size in advance. A request whose body never comes holds
	// that much, and no more.
	rawTrustLength = 1 << 20
	// rawAnswerGrace is how long the response to a request whose body could
	// not be sent is still waited for.
	rawAnswerGrace = time.Second
	// rawLinger is how long the client side of an ended session keeps reading
	// what the client still sends.
	rawLinger = 5 * time.Second
)

var (
	errRawRelay = errors.New("martian: relaying the connection untouched")
	// errRawGraceElapsed ends the reading of a request line that did not
	// complete in time.
	errRawGraceElapsed = errors.New("martian: request line did not complete")
	// errRawIdle means that nothing came in from the client for a moment.
	errRawIdle        = errors.New("martian: idle")
	errRawNotARequest = errors.New("martian: malformed HTTP request")
)

// ErrUpstreamClosed is the error a request is answered with when the
// connection to the origin server ended before its response came.
var ErrUpstreamClosed = errors.New("martian: upstream connection closed")

// Raw mode reads HTTP/1.x with the rawhttp package and sends what it read
// unchanged. A client connection is served by two kinds of goroutines: the
// client side is read by the one that runs handleRaw, and every connection to
// an origin server has one of its own that reads responses. Requests are
// forwarded as soon as they are complete; their responses are matched to them
// in the order they were written. Nothing that reads the client side waits for
// a response, so a request an origin never answers does not stall the stream:
// that is what makes the proxy safe for malformed and ambiguous messages,
// where the next request may already be inside the previous body.
func (p *Proxy) handleRaw(ctx *Context, conn net.Conn, brw *bufio.ReadWriter) error {
	s := &rawSession{
		p:    p,
		conn: conn,
		br:   brw.Reader,
		bw:   brw.Writer,
		brw:  brw,
		sess: ctx.Session(),
	}
	s.cond = sync.NewCond(&s.mu)
	s.tls, _ = tlsConn(conn)

	err := s.clientLoop()
	s.shutdown()
	if err != nil && !isCloseable(err) {
		err = errClose
	}
	return err
}

// rawSession is one client connection in raw mode.
type rawSession struct {
	p    *Proxy
	conn net.Conn
	br   *bufio.Reader
	bw   *bufio.Writer
	brw  *bufio.ReadWriter
	sess *Session
	tls  *tls.Conn

	wmu sync.Mutex // serializes writes to the client

	mu      sync.Mutex
	cond    *sync.Cond
	up      *rawUpstream
	ups     []*rawUpstream // every connection to an origin server that is not finished
	pipe    bool           // the client side is not parsed anymore
	closing bool           // the client side is finished
	abort   bool           // the whole session is to be torn down

	// relaying is the request whose body broke off and whose rest of the
	// connection is being passed on; it is reported to RawTap when that ends.
	// Only the goroutine of the client connection touches it.
	relaying *rawExchange
}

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

func (p *Proxy) rawGrace() time.Duration {
	if p.RawGracePeriod > 0 {
		return p.RawGracePeriod
	}
	return defaultRawGracePeriod
}

func (p *Proxy) rawCloseDelay() time.Duration {
	if p.RawCloseDelay > 0 {
		return p.RawCloseDelay
	}
	return defaultRawCloseDelay
}

func (s *rawSession) deadlines() (hdr, body time.Time) {
	t0 := time.Now()
	if d := s.p.readHeaderTimeout(); d > 0 {
		hdr = t0.Add(d)
	}
	if d := s.p.ReadTimeout; d > 0 {
		body = t0.Add(d)
	}
	return hdr, body
}

// grace tells how long to wait for the rest of a request line that a client
// began to send. At the start of a connection nothing is waiting on the proxy,
// so the line is waited for like any other; once there is an origin connection
// the bytes cannot be held back for long.
func (s *rawSession) grace() time.Duration {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.up == nil || s.up.closed {
		return 0
	}
	return s.p.rawGrace()
}

func (s *rawSession) clientLoop() error {
	conn, br, p := s.conn, s.br, s.p
	for {
		if p.Closing() {
			return errClose
		}
		hdrDeadline, bodyDeadline := s.deadlines()

		var line, term []byte
		var err error
		for {
			line, term, _, err = readStartLine(conn, br, hdrDeadline, s.grace())
			if !errors.Is(err, errRawIdle) {
				break
			}
			// Nothing came in for a moment: a good time to notice that the
			// connection is over.
			if s.isClosing() {
				return s.discard()
			}
		}
		switch {
		case errors.Is(err, errRawGraceElapsed):
			return s.pipeBytes(line)
		case err != nil:
			// Bytes that are left after the last complete request belong to
			// the connection; pass them on before it goes away.
			if len(line) > 0 {
				s.relayLine(line)
			}
			return err
		case !isRequestLine(line):
			// Not the first line of a request that can be parsed. On a fresh
			// connection it may still be a request the origin understands;
			// its head is sent as it is when it says where.
			if handled, herr := s.pipeHead(line, term); handled {
				if herr != nil {
					return herr
				}
				return s.pipeBytes(nil)
			}
			return s.pipeBytes(append(line, term...))
		}

		rl, _ := rawhttp.ParseRequestLine(line)
		if rl.Method == http.MethodConnect {
			return s.connect(line, term)
		}
		conn.SetReadDeadline(hdrDeadline)
		h, err := rawhttp.ReadHead(br, line, term, rawMaxHead)
		if err != nil {
			log.Errorf("martian: failed to read request: %v", err)
			if h == nil {
				h = &rawhttp.Head{Raw: append(append([]byte{}, line...), term...)}
			}
			return s.pipeBytes(h.Raw)
		}
		if s.isClosing() {
			// The connection ended while the request was coming in; the
			// request arrived too late to be sent.
			return s.discard()
		}

		switch err := s.request(h, rl, bodyDeadline); {
		case errors.Is(err, errRawRelay):
			return s.pipeBytes(nil)
		case err != nil:
			return err
		}
	}
}

// Keys of the heads of a message in its martian Context. See RawRequestHead.
const (
	rawRequestHeadKey  = "martian.rawRequestHead"
	rawResponseHeadKey = "martian.rawResponseHead"
)

// RawRequestHead returns the head of a request as the proxy received it, when
// the proxy has RawHTTP set: its start line and header fields with the bytes,
// order and spelling they had on the wire. A modifier can record the request
// the way it is sent with it: rawhttp.SnapshotRequest, then
// rawhttp.ResolveRequestOriginForm for a request that goes to an origin
// server or rawhttp.ResolveRequest for one that goes through a proxy, give
// the bytes it is forwarded with.
func RawRequestHead(req *http.Request) (*rawhttp.Head, bool) {
	ctx := NewContext(req)
	if ctx == nil {
		return nil, false
	}
	head, _ := ctx.Get(rawRequestHeadKey)
	h, ok := head.(*rawhttp.Head)
	return h, ok
}

// RawResponseHead returns the head of a response as the origin sent it. See
// RawRequestHead.
func RawResponseHead(res *http.Response) (*rawhttp.Head, bool) {
	if res.Request == nil {
		return nil, false
	}
	ctx := NewContext(res.Request)
	if ctx == nil {
		return nil, false
	}
	head, _ := ctx.Get(rawResponseHeadKey)
	h, ok := head.(*rawhttp.Head)
	return h, ok
}

// isRequestLine reports whether line looks like the first line of a request.
func isRequestLine(line []byte) bool {
	_, ok := rawhttp.ParseRequestLine(line)
	return ok
}

// readStartLine reads the first line of the next request.
//
// A client may send a request in several pieces, and the next one of them
// must not have to wait for a response: once part of a line arrived, the rest
// is waited for, for at most grace, and what came is returned incomplete when
// it does not. With a grace of zero the line is simply waited for.
//
// With a grace, the read deadline is short enough to notice a line that stops
// halfway; when nothing came in before it expires, errRawIdle is returned and
// the caller waits again, unless the proxy's own deadline passed.
func readStartLine(conn net.Conn, br *bufio.Reader, deadline time.Time, grace time.Duration) (line, term []byte, complete bool, err error) {
	wait := deadline
	if grace > 0 {
		if d := time.Now().Add(rawPollInterval); wait.IsZero() || d.Before(wait) {
			wait = d
		}
	}
	if err = conn.SetReadDeadline(wait); err != nil {
		return nil, nil, false, err
	}

	line, term, err = rawhttp.Line(br)
	switch {
	case err == nil:
		return line, term, true, nil
	case len(line) == 0:
		if isTimeout(err) && (deadline.IsZero() || time.Now().Before(deadline)) {
			return nil, nil, false, errRawIdle
		}
	case isTimeout(err) && grace > 0:
		return restOfLine(conn, br, line, time.Now().Add(grace))
	}
	return line, nil, false, err
}

// restOfLine waits, until limit, for the end of a line of which the first
// bytes were read.
func restOfLine(conn net.Conn, br *bufio.Reader, first []byte, limit time.Time) (line, term []byte, complete bool, err error) {
	line = append([]byte{}, first...)
	for {
		until := limit
		if d := time.Now().Add(rawPollInterval); d.Before(until) {
			until = d
		}
		if err = conn.SetReadDeadline(until); err != nil {
			return line, nil, false, err
		}
		var more []byte
		more, term, err = rawhttp.Line(br)
		line = append(line, more...)
		switch {
		case err == nil:
			return line, term, true, nil
		case isTimeout(err) && time.Now().Before(limit):
			// Keep waiting for the rest.
		case isTimeout(err):
			return line, nil, false, errRawGraceElapsed
		default:
			return line, nil, false, err
		}
	}
}

func isTimeout(err error) bool {
	ne, ok := err.(net.Error)
	return ok && ne.Timeout()
}

// connect handles a CONNECT request. Its head was read as raw bytes; they are
// parsed once more with net/http, so that the proxy handles the request the
// way it does without RawHTTP: with a tunnel, or with a MITM connection whose
// requests come back through the raw engine.
func (s *rawSession) connect(start, term []byte) error {
	h, err := rawhttp.ReadHead(s.br, start, term, rawMaxHead)
	if err != nil {
		log.Errorf("martian: failed to read request: %v", err)
		return err
	}
	req, err := http.ReadRequest(bufio.NewReader(io.MultiReader(bytes.NewReader(h.Raw), s.br)))
	if err != nil {
		log.Errorf("martian: failed to read request: %v", err)
		return err
	}
	req.RemoteAddr = s.conn.RemoteAddr().String()
	if req.URL.Host == "" {
		req.URL.Host = req.Host
	}
	if s.tls != nil {
		s.sess.MarkSecure()
		cs := s.tls.ConnectionState()
		req.TLS = &cs
	}
	ctx := withSession(s.sess)
	req = req.WithContext(ctx.addToContext(req.Context()))

	return s.p.handleConnectRequest(ctx, req, s.sess, s.brw, s.conn)
}

// request handles one parsed request: it runs the request modifier, writes
// the request to an origin server and queues it for its response.
func (s *rawSession) request(h *rawhttp.Head, rl rawhttp.RequestLine, bodyDeadline time.Time) error {
	p := s.p
	major, minor, _ := http.ParseHTTPVersion(rl.Proto)
	frame := rawhttp.RequestFrame(h, major, minor)

	req := s.newRequest(h, rl, major, minor, frame)
	ctx := withSession(s.sess)
	req = req.WithContext(ctx.addToContext(req.Context()))
	ctx.Set(rawRequestHeadKey, h)

	ex := &rawExchange{req: req, head: h, base: rawhttp.SnapshotRequest(req), frame: frame}
	if frame.Kind == rawhttp.FramingLength || frame.Kind == rawhttp.FramingChunked {
		ex.body = rawhttp.NewBody(s.br, frame)
		req.Body = ex.body
		req.Trailer = announcedTrailers(h)
		ex.body.SetTrailer(req.Trailer)
	}
	if upgradeType(req.Header) != "" {
		ex.upgrade = true
		ex.upgradec = make(chan io.ReadWriteCloser, 1)
		ex.tunneldone = make(chan bool, 2)
	}
	ex.closeAfter = req.Close

	if err := p.reqmod.ModifyRequest(req); err != nil {
		log.Errorf("martian: error modifying request: %v", err)
	}
	if s.sess.Hijacked() {
		log.Debugf("martian: connection hijacked by request modifier")
		return errClose
	}
	s.conn.SetReadDeadline(bodyDeadline)

	if ctx.SkippingRoundTrip() {
		return s.skipRoundTrip(ex)
	}
	s.planBody(ex)

	target, err := s.target(req)
	if err != nil {
		return s.failRequest(ex, nil, err)
	}
	ex.target = target

	out, err := resolveFor(target)(h, ex.base, req)
	if err != nil {
		return s.failRequest(ex, nil, err)
	}
	up, err := s.acquire(ex)
	if err != nil {
		return s.failRequest(ex, out, err)
	}

	sent, err := s.send(up, ex, out)
	switch {
	case !sent:
	case errors.Is(err, errRawRelay):
		// The framing of the body is broken: what follows it on the
		// connection is passed on untouched. What came is told now, and the
		// rest with it once the relay ends.
		s.relaying = ex
		p.peek(ex)
	default:
		p.tapRequest(ex)
	}
	if err != nil {
		if errors.Is(err, errRawRelay) {
			return errRawRelay
		}
		return err
	}
	if !ex.upgrade {
		return nil
	}
	return s.awaitUpgrade(ex)
}

// planBody decides how the body of ex is sent: as it was read, or as the body
// a modifier put in its place, with the framing of the request's
// ContentLength and TransferEncoding fields.
func (s *rawSession) planBody(ex *rawExchange) {
	req := ex.req
	before := rawhttp.StructFrame(ex.base.ContentLength, ex.base.TransferEncoding)
	body, frame, te, fromOriginal := planNewBody(req.Body, ex.body, before, req.ContentLength, req.TransferEncoding)
	if body == nil {
		return
	}
	ex.newBody, ex.newFrame, ex.reframed = body, frame, fromOriginal
	req.TransferEncoding = te
	ex.dropReplay()
}

// planNewBody decides what is written in place of the original body: the body
// a modifier put in its place, or the content of the original one when the
// modifier changed its framing. before is the framing of the message's
// ContentLength and TransferEncoding fields before the modifier ran;
// contentLength and te are their values now.
//
// body is nil when the original body is sent as it was read. out is the
// TransferEncoding to write the body with, and fromOriginal tells that the
// body is read from the original one, which then must not be read separately.
func planNewBody(left io.Reader, orig *rawhttp.Body, before rawhttp.Frame, contentLength int64, te []string) (body io.Reader, frame rawhttp.Frame, out []string, fromOriginal bool) {
	frame = rawhttp.StructFrame(contentLength, te)
	content, changed := bodyChanged(left, orig)
	if !changed {
		if content, fromOriginal = reframed(before, frame, content, orig); content == nil {
			return nil, frame, te, false
		}
	}
	if contentLength <= 0 && len(te) == 0 {
		// A body with content but no length of its own is sent chunked, the
		// way net/http sends it.
		if n, known := readerLen(content); !known || n > 0 {
			te = []string{"chunked"}
		}
	}
	return content, rawhttp.StructFrame(contentLength, te), te, fromOriginal
}

// reframed returns the content of a body that was not changed, to be written
// with now when the modifier changed the framing from before. fromOriginal
// tells that the body returned reads the original one.
func reframed(before, now rawhttp.Frame, content io.Reader, orig *rawhttp.Body) (body io.Reader, fromOriginal bool) {
	if orig == nil || sameFraming(before, now) {
		return nil, false
	}
	if content == nil {
		// Nothing of the body was read: its content is the original's.
		return io.MultiReader(bytes.NewReader(bytes.Clone(orig.Decoded())), decodedRest{orig}), true
	}
	return content, false
}

// sameFraming reports whether a body is written the same way with two
// framings: a length that only differs is left to the body, as a modifier may
// mean it to.
func sameFraming(before, now rawhttp.Frame) bool {
	switch before.Kind {
	case rawhttp.FramingNone, rawhttp.FramingLength:
		return now.Kind == rawhttp.FramingNone || now.Kind == rawhttp.FramingLength
	default:
		return before.Kind == now.Kind
	}
}

// decodedRest reads the rest of a body and does not keep its raw bytes.
type decodedRest struct{ b *rawhttp.Body }

func (r decodedRest) Read(p []byte) (int, error) {
	n, err := r.b.Read(p)
	r.b.TakeRaw()
	return n, err
}

// send writes the head of ex to up and queues it for its response, then
// writes its body. sent is false when the request could not be delivered and
// the client got an error response instead.
func (s *rawSession) send(up *rawUpstream, ex *rawExchange, out []byte) (sent bool, err error) {
	if up.target.absForm {
		out = absoluteForm(out, ex.req, up.target)
	}
	whole := ex.newBody == nil && ex.body != nil && ex.body.Done()
	// Bytes of the body that are already here go out together with the head
	// when they are handed on as one: to RawTap, or for a second attempt.
	// Otherwise sendBody writes them right after it, and nothing of the
	// request is kept for a second attempt.
	joined := true
	if whole {
		joined = s.p.RawTap != nil || ex.replayable() && len(out)+ex.body.RawLen() <= rawMaxReplayBody
		if joined {
			out = append(out, ex.body.TakeRaw()...)
		}
	}
	// When the whole request is here, and what follows it on the connection
	// is not part of it, a tap is told of it before any of it is written.
	if ex.newBody == nil && ex.frame.Kind != rawhttp.FramingUnknown && (ex.body == nil || ex.body.Done()) {
		s.p.tapWritten(ex, out)
	}
	w := s.wireWriter(up, ex, len(out))
	if n, werr := w.Write(out); werr != nil {
		s.detach(up)
		// The origin may have closed an idle connection that was just reused.
		// Nothing of the request reached it, so the request goes out again on
		// a new one.
		if n == 0 && ex.firstRetry() {
			if next, derr := s.acquire(ex); derr == nil {
				return s.send(next, ex, out)
			}
		}
		return false, s.failRequest(ex, out, werr)
	}
	if ex.replayable() && joined {
		ex.keepReplay(out)
	}
	if err := s.enqueue(up, ex); err != nil {
		return false, s.failRequest(ex, out, err)
	}
	if err := s.sendBody(up, ex, w); err != nil {
		if errors.Is(err, errRawRelay) {
			return true, err
		}
		s.detach(up)
		return true, err
	}
	return true, nil
}

func (s *rawSession) enqueue(up *rawUpstream, ex *rawExchange) error {
	s.mu.Lock()
	if up.closed || s.abort {
		s.mu.Unlock()
		return ErrUpstreamClosed
	}
	up.queue = append(up.queue, ex)
	s.mu.Unlock()
	s.cond.Broadcast()
	return nil
}

// sendBody writes the body of ex after its head, to w.
func (s *rawSession) sendBody(up *rawUpstream, ex *rawExchange, w io.Writer) error {
	if ex.newBody != nil {
		werr := rawhttp.WriteBody(w, ex.newBody, ex.newFrame)
		if werr == nil && ex.newFrame.Kind == rawhttp.FramingChunked {
			werr = rawhttp.WriteTrailer(w, ex.req.Trailer)
		}
		// The original body is not sent anymore; it still has to be read,
		// unless the new one is read from it.
		if ex.body != nil && !ex.reframed {
			if berr := ex.body.Pump(io.Discard); berr != nil && werr == nil {
				if framingErr(berr) {
					return errRawRelay
				}
				werr = berr
			}
		}
		if werr != nil {
			return werr
		}
		if ex.frame.Kind == rawhttp.FramingUnknown {
			return errRawRelay
		}
		return nil
	}
	if ex.body == nil {
		if ex.frame.Kind == rawhttp.FramingUnknown {
			return errRawRelay
		}
		return nil
	}

	// Bytes a modifier already read from the body were kept; they go first.
	raw := ex.body.TakeRaw()
	if len(raw) > 0 {
		if _, err := w.Write(raw); err != nil {
			return s.bodyWriteError(up, ex, err)
		}
		ex.addReplay(raw)
	}
	if ex.body.Done() {
		return nil
	}

	// From here on the body is streamed: it cannot be sent a second time.
	ex.dropReplay()
	if err := ex.body.Pump(w); err != nil {
		return s.bodyWriteError(up, ex, err)
	}
	return nil
}

// bodyWriteError handles a failure while the body of ex was being sent: the
// origin went away before the body was complete. A body whose framing is
// broken is followed by whatever the client sends next; that is passed on
// untouched.
//
// The origin may have answered already, as it does when it rejects a request
// before reading its body. The request stays queued so that the response is
// delivered if it comes; when none comes soon the origin connection is closed,
// which answers the request with an error. The rest of the body is read but
// not sent, so that the connection stays in step with the client.
func (s *rawSession) bodyWriteError(up *rawUpstream, ex *rawExchange, err error) error {
	if framingErr(ex.body.Err()) {
		return errRawRelay
	}
	s.detach(up)
	if deadline := time.Now().Add(rawAnswerGrace); !ex.isAnswered() {
		for !ex.isAnswered() && time.Now().Before(deadline) {
			time.Sleep(5 * time.Millisecond)
		}
		if !ex.isAnswered() {
			up.conn.Close()
		}
	}
	if derr := ex.body.Pump(io.Discard); derr != nil {
		return errClose
	}
	return nil
}

func (ex *rawExchange) isAnswered() bool {
	ex.mu.Lock()
	defer ex.mu.Unlock()
	return ex.answered
}

// framingErr reports whether a body stopped because its framing is broken, as
// opposed to a failure of the connection it is read from.
func framingErr(err error) bool {
	return errors.Is(err, rawhttp.ErrMalformedChunk) || errors.Is(err, io.ErrUnexpectedEOF)
}

// bodyChanged reports whether the body a modifier left behind differs from the
// original one, and returns what it holds. A modifier that reads a body and
// puts what it read back, as body-decoding modifiers do, leaves the message as
// it was. The reader returned can be read from the start, whether the body
// changed or not; it is nil when the body is the original one and nothing was
// read of it.
func bodyChanged(left io.Reader, orig *rawhttp.Body) (io.Reader, bool) {
	if left == nil {
		left = http.NoBody
	}
	if orig == nil {
		// The message had no body that could be read.
		if n, known := readerLen(left); known {
			if n == 0 {
				return nil, false
			}
			return left, true
		}
		got, _ := io.ReadAll(left)
		if len(got) == 0 {
			return nil, false
		}
		return bytes.NewReader(got), true
	}
	if left == io.Reader(orig) {
		return nil, false
	}
	if !orig.Done() && orig.Err() == nil {
		// The original is still being read: the modifier put a body in its
		// place without reading it to the end.
		return left, true
	}
	// The original ended, well or badly: what the modifier put back is only
	// a different body when its content differs from what was read.
	decoded := orig.Decoded()
	if seeker, ok := left.(io.Seeker); ok {
		equal, err := compareSeekable(decoded, seeker)
		seeker.Seek(0, io.SeekStart)
		if err == nil {
			return left, !equal
		}
	}
	// What the modifier put back is read once, compared with what was read
	// of the original as it comes: nothing of it is copied while it is the
	// same content.
	var same contentCompare
	same.want = decoded
	io.Copy(&same, left)
	switch {
	case same.diff != nil:
		return bytes.NewReader(same.diff), true
	case same.n < len(decoded):
		return bytes.NewReader(decoded[:same.n]), true
	}
	// The original ended: its content stays as it is while it is read again.
	return bytes.NewReader(decoded), false
}

// contentCompare reads a body a modifier put back, comparing it with want,
// the content of the original one. While it is the same nothing is kept: the
// bytes are the start of want. From the byte that differs on, the content is
// kept in diff, so that the body can be read again from the start.
type contentCompare struct {
	want []byte
	n    int    // bytes read so far, all the same as want
	diff []byte // the content read, from the byte that differs
}

func (c *contentCompare) Write(p []byte) (int, error) {
	if c.diff != nil {
		c.diff = append(c.diff, p...)
		return len(p), nil
	}
	n := min(len(p), len(c.want)-c.n)
	k := n
	if !bytes.Equal(p[:n], c.want[c.n:c.n+n]) {
		for k = 0; k < n && p[k] == c.want[c.n+k]; k++ {
		}
	}
	if k == len(p) {
		c.n += n
		return len(p), nil
	}
	c.diff = append(make([]byte, 0, c.n+len(p)), c.want[:c.n+k]...)
	c.diff = append(c.diff, p[k:]...)
	return len(p), nil
}

// readerLen returns the number of bytes left in r when that is known without
// reading it.
func readerLen(r io.Reader) (int64, bool) {
	switch v := r.(type) {
	case *bytes.Reader:
		return int64(v.Len()), true
	case *bytes.Buffer:
		return int64(v.Len()), true
	case *strings.Reader:
		return int64(v.Len()), true
	}
	return 0, false
}

// compareSeekable compares the content of a seekable body with want without
// taking it away.
func compareSeekable(want []byte, s io.Seeker) (bool, error) {
	r, ok := s.(io.Reader)
	if !ok {
		return false, io.ErrNoProgress
	}
	if _, err := s.Seek(0, io.SeekStart); err != nil {
		return false, err
	}
	buf := make([]byte, 32*1024)
	off := 0
	for {
		n, err := r.Read(buf)
		if n > 0 {
			if off+n > len(want) || !bytes.Equal(buf[:n], want[off:off+n]) {
				return false, nil
			}
			off += n
		}
		switch {
		case err == io.EOF:
			return off == len(want), nil
		case err != nil:
			return false, err
		case n == 0:
			return false, io.ErrNoProgress
		}
	}
}

// skipRoundTrip answers ex without contacting an origin server.
func (s *rawSession) skipRoundTrip(ex *rawExchange) error {
	// The request is not sent, and is still one a tap keeps.
	defer s.unsentTap(ex, s.unsentHead(ex))()
	res := proxyutil.NewResponse(200, nil, ex.req)
	if err := s.p.resmod.ModifyResponse(res); err != nil {
		log.Errorf("martian: error modifying response: %v", err)
	}
	if s.sess.Hijacked() {
		return errClose
	}
	closing := errClose
	if !ex.req.ProtoAtLeast(1, 1) || ex.closeAfter || res.Close || s.p.Closing() || s.p.CloseAfterReply {
		res.Close = true
	} else {
		closing = nil
	}
	if err := s.writeResponse(res, false); err != nil {
		return err
	}
	if closing != nil {
		return closing
	}
	return s.drainOriginal(ex)
}

// unsentHead is the head ex would be written with, or nil when there is none.
func (s *rawSession) unsentHead(ex *rawExchange) []byte {
	target, err := s.target(ex.req)
	if err != nil {
		return nil
	}
	out, err := resolveFor(target)(ex.head, ex.base, ex.req)
	if err != nil {
		return nil
	}
	return out
}

// resolveFor returns the func that makes the head of a request, as it was
// received, into the bytes to write for it to t. An origin server gets the
// request line in origin-form, as a client writes it to one; a proxy the
// request goes through gets it in absolute-form.
func resolveFor(t rawTarget) func(*rawhttp.Head, *rawhttp.RequestView, *http.Request) ([]byte, error) {
	if t.absForm {
		return rawhttp.ResolveRequest
	}
	return rawhttp.ResolveRequestOriginForm
}

// unsentTap tells the tap of a request that is not sent, with the bytes it
// would have been written with. It is told at once when the whole body of the
// request is here, and by the func returned once the rest of it was read.
func (s *rawSession) unsentTap(ex *rawExchange, out []byte) func() {
	if bodyAtHand(ex) {
		s.p.tapUnsent(ex, out)
	}
	return func() { s.p.tapUnsent(ex, out) }
}

// failRequest answers a request that could not be sent with an error response.
// The connection stays usable for the next request. out is the head the
// request would have been written with, when there is one.
func (s *rawSession) failRequest(ex *rawExchange, out []byte, err error) error {
	log.Errorf("martian: failed to round trip: %v", err)
	// The request is not sent, and is still one a tap keeps.
	defer s.unsentTap(ex, out)()
	res := s.p.errorResponse(ex.req, err)
	s.p.warning(res.Header, err)
	if rerr := s.p.resmod.ModifyResponse(res); rerr != nil {
		log.Errorf("martian: error modifying response: %v", rerr)
	}
	if s.sess.Hijacked() {
		return errClose
	}
	// A client that waits for 100 Continue before it sends the body would
	// never send it: the connection cannot be kept for a next request.
	if expectsContinue(ex.head) || !ex.req.ProtoAtLeast(1, 1) || ex.closeAfter || res.Close || s.p.Closing() {
		res.Close = true
	}
	if werr := s.writeResponse(res, false); werr != nil {
		return werr
	}
	if res.Close {
		return errClose
	}
	return s.drainOriginal(ex)
}

// drainOriginal reads the rest of the original request body, which was not
// sent or will not be sent.
func (s *rawSession) drainOriginal(ex *rawExchange) error {
	switch {
	case ex.body == nil:
		if ex.frame.Kind == rawhttp.FramingUnknown {
			return errClose
		}
	case !ex.body.Done():
		if err := ex.body.Pump(io.Discard); err != nil {
			return errClose
		}
	}
	return nil
}

// writeResponse writes a response to the client that did not come from an
// origin server as raw bytes.
func (s *rawSession) writeResponse(res *http.Response, close bool) error {
	if s.isClosing() {
		// The client was already told that the connection is over.
		return errClose
	}
	if close {
		res.Close = true
	}
	s.wmu.Lock()
	defer s.wmu.Unlock()
	if err := res.Write(s.bw); err != nil {
		log.Errorf("martian: got error while writing response back to client: %v", err)
		return err
	}
	if err := s.bw.Flush(); err != nil {
		log.Errorf("martian: got error while flushing response back to client: %v", err)
		return err
	}
	return nil
}

// target returns where req is sent.
func (s *rawSession) target(req *http.Request) (rawTarget, error) {
	switch req.URL.Scheme {
	case "http", "https":
	default:
		return rawTarget{}, fmt.Errorf("martian: unsupported scheme: %q", req.URL.Scheme)
	}
	host := req.URL.Host
	if host == "" {
		host = req.Host
	}
	if host == "" {
		return rawTarget{}, fmt.Errorf("http: no Host in request URL")
	}
	hostname, port := splitHostPort(host)
	if port == "" {
		if req.URL.Scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}
	t := rawTarget{scheme: req.URL.Scheme, addr: net.JoinHostPort(hostname, port)}

	if s.p.proxyURL != nil {
		u, err := s.p.proxyURL(req)
		if err != nil {
			return rawTarget{}, err
		}
		if u != nil {
			switch u.Scheme {
			case "http", "https", "socks5":
			default:
				return rawTarget{}, fmt.Errorf("martian: unsupported proxy scheme: %s", u.Scheme)
			}
			t.proxy = u
			t.via = u.String()
			// Through an HTTP proxy, plain http requests are sent to the
			// proxy with an absolute-form request line.
			t.absForm = req.URL.Scheme == "http" && u.Scheme != "socks5"
		}
	}
	t.key = t.scheme + "://" + t.addr + " via " + t.via
	return t, nil
}

func splitHostPort(host string) (hostname, port string) {
	hostname, port, err := net.SplitHostPort(host)
	if err != nil {
		return host, ""
	}
	return hostname, port
}

// acquire returns a connection to the target of ex. A session keeps one
// connection at a time; a connection to another target is dropped first, and
// the responses still pending on it are waited for, for a bounded time.
func (s *rawSession) acquire(ex *rawExchange) (*rawUpstream, error) {
	s.mu.Lock()
	if up := s.up; up != nil && up.target.key == ex.target.key && !up.closed {
		s.mu.Unlock()
		return up, nil
	}
	old := s.up
	s.up = nil
	s.mu.Unlock()

	if old != nil {
		s.retire(old)
	}

	up, err := s.dial(ex.req.Context(), ex.target)
	if err != nil {
		return nil, err
	}
	if err := s.adopt(up, false); err != nil {
		return nil, err
	}
	return up, nil
}

// adopt starts the response loop of a new connection, and makes it the
// connection of the session when the session has none. Every connection has
// exactly one loop, whatever else is going on in the session.
func (s *rawSession) adopt(up *rawUpstream, pipe bool) error {
	s.mu.Lock()
	if s.abort {
		s.mu.Unlock()
		up.conn.Close()
		return ErrUpstreamClosed
	}
	if pipe {
		s.pipe = true
	}
	if s.up == nil || s.up.closed {
		s.up = up
	}
	s.mu.Unlock()
	s.cond.Broadcast()

	go s.p.rawUpstreamLoop(s, up)
	return nil
}

// track makes a connection that is being served already the connection of the
// session, when the session has none.
func (s *rawSession) track(up *rawUpstream) {
	s.mu.Lock()
	if s.up == nil || s.up.closed {
		s.up = up
	}
	s.mu.Unlock()
	s.cond.Broadcast()
}

// pipeHead sends the head of a request whose first line is not a request line
// as it is, to the host its Host field names. Nothing of the connection is
// parsed after it: the rest is passed on untouched. handled tells that the
// line was taken, with the error that stopped it if any.
func (s *rawSession) pipeHead(line, term []byte) (handled bool, err error) {
	s.mu.Lock()
	up := s.up
	s.mu.Unlock()
	if up != nil && !up.closed {
		// There is a connection to pass the bytes on to.
		return false, nil
	}

	h, err := rawhttp.ReadHead(s.br, line, term, rawMaxHead)
	if err != nil {
		return true, err
	}
	host := strings.TrimSpace(h.Header().Get("Host"))
	hostname, port := splitHostPort(host)
	if host == "" || hostname == "" {
		return true, errRawNotARequest
	}
	scheme := "http"
	if port == "" {
		port = "80"
	}
	if s.tls != nil {
		scheme, port = "https", "443"
	}
	t := rawTarget{scheme: scheme, addr: net.JoinHostPort(hostname, port), key: "raw " + host}
	if s.p.proxyURL != nil {
		// The function may read the request, as http.ProxyFromEnvironment
		// does: it is given what the head says of it.
		req := &http.Request{
			Method: http.MethodGet,
			URL:    &url.URL{Scheme: scheme, Host: host},
			Host:   host,
		}
		proxy, perr := s.p.proxyURL(req)
		if perr != nil {
			return true, perr
		}
		if proxy != nil {
			t.proxy, t.via = proxy, proxy.String()
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), rawDialTimeout)
	defer cancel()
	up, err = s.dial(ctx, t)
	if err != nil {
		return true, err
	}
	if err := s.adopt(up, true); err != nil {
		return true, err
	}
	if _, err := up.conn.Write(h.Raw); err != nil {
		return true, err
	}
	return true, nil
}

// retire stops a connection from being used and waits, for a bounded time, for
// the responses that are still pending on it.
func (s *rawSession) retire(up *rawUpstream) {
	s.detach(up)
	select {
	case <-up.done:
	case <-time.After(s.p.rawCloseDelay()):
	}
}

// detach stops a connection from being used. Its response loop ends once the
// requests queued on it are answered.
func (s *rawSession) detach(up *rawUpstream) {
	s.mu.Lock()
	if s.up == up {
		s.up = nil
	}
	up.closed = true
	s.mu.Unlock()
	s.cond.Broadcast()
}

func (s *rawSession) dial(ctx context.Context, t rawTarget) (*rawUpstream, error) {
	conn, err := s.p.rawConnect(ctx, t)
	if err != nil {
		return nil, err
	}
	nosigpipe.IgnoreSIGPIPE(conn)
	up := &rawUpstream{
		target: t,
		conn:   conn,
		br:     bufio.NewReader(conn),
		done:   make(chan struct{}),
	}
	up.tls, _ = tlsConn(conn)
	s.mu.Lock()
	s.ups = append(s.ups, up)
	s.mu.Unlock()
	return up, nil
}

// rawConnect connects to a target: with the dial func of the proxy when there
// is one, otherwise directly or through the upstream proxy.
func (p *Proxy) rawConnect(ctx context.Context, t rawTarget) (net.Conn, error) {
	if p.rawDial != nil {
		return p.rawDial(ctx, "tcp", t.addr, t.scheme)
	}
	conn, err := p.rawConnectVia(ctx, t)
	if err != nil || t.scheme != "https" {
		return conn, err
	}
	host, _, err := net.SplitHostPort(t.addr)
	if err != nil {
		host = t.addr
	}
	cfg := p.clientTLSConfig()
	if cfg.ServerName == "" {
		cfg.ServerName = host
	}
	// HTTP/2 is not negotiated: its frames are not HTTP/1.x bytes.
	cfg.NextProtos = []string{"http/1.1"}
	tc := tls.Client(conn, cfg)
	if err := tc.HandshakeContext(ctx); err != nil {
		conn.Close()
		return nil, err
	}
	return tc, nil
}

// rawConnectVia connects to an address directly or through the upstream proxy
// of the proxy. A CONNECT tunnel is left as it is; TLS is set up by the
// caller.
func (p *Proxy) rawConnectVia(ctx context.Context, t rawTarget) (net.Conn, error) {
	if t.proxy == nil {
		return p.dial(ctx, "tcp", t.addr)
	}
	if t.scheme == "http" && t.proxy.Scheme != "socks5" {
		// A plain http request goes to the proxy itself.
		conn, err := p.dial(ctx, "tcp", canonicalAddr(t.proxy))
		if err != nil || t.proxy.Scheme != "https" {
			return conn, err
		}
		cfg := p.clientTLSConfig()
		if cfg.ServerName == "" {
			cfg.ServerName = t.proxy.Hostname()
		}
		tc := tls.Client(conn, cfg)
		if err := tc.HandshakeContext(ctx); err != nil {
			conn.Close()
			return nil, err
		}
		return tc, nil
	}

	req := &http.Request{Method: http.MethodConnect, URL: &url.URL{Host: t.addr}, Host: t.addr}
	var (
		res  *http.Response
		conn net.Conn
		err  error
	)
	switch t.proxy.Scheme {
	case "http", "https":
		res, conn, err = p.connectHTTP(req, t.proxy)
	case "socks5":
		res, conn, err = p.connectSOCKS5(req, t.proxy)
	}
	if err != nil {
		return nil, err
	}
	res.Body.Close()
	if conn == nil || res.StatusCode/100 != 2 {
		// The upstream proxy did not make the tunnel. Its answer is not a
		// connection to speak TLS on.
		if conn != nil {
			conn.Close()
		}
		return nil, fmt.Errorf("martian: CONNECT rejected with status code: %d", res.StatusCode)
	}
	return conn, nil
}

func canonicalAddr(u *url.URL) string {
	port := u.Port()
	if port == "" {
		if u.Scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}
	return net.JoinHostPort(u.Hostname(), port)
}

// pipeBytes passes everything the client sends from now on to the origin
// connection as it is, prefix first, until the client closes its side. When
// relaying is the request whose body broke off, the bytes are part of what
// was written for it, and it is reported once the relay ends.
func (s *rawSession) pipeBytes(prefix []byte) error {
	ex := s.relaying
	s.relaying = nil
	up, err := s.enterPipeMode()
	if err != nil {
		log.Errorf("martian: failed to read request: %v", err)
		s.p.tapRequest(ex)
		return err
	}
	s.conn.SetReadDeadline(time.Time{})
	var w io.Writer = up.conn
	if ex != nil {
		w = &rawWire{w: up.conn, ex: ex}
	}
	if len(prefix) > 0 {
		if _, werr := w.Write(prefix); werr != nil {
			s.p.tapRequest(ex)
			return werr
		}
	}
	_, cerr := io.Copy(w, s.br)
	if cw, ok := asCloseWriter(up.conn); ok {
		cw.CloseWrite()
	}
	s.p.tapRequest(ex)
	if cerr != nil {
		return cerr
	}
	return io.EOF
}

// enterPipeMode switches the session over to passing bytes on untouched and
// returns the connection to pass them to.
func (s *rawSession) enterPipeMode() (*rawUpstream, error) {
	s.mu.Lock()
	up := s.up
	if up == nil || up.closed || s.abort {
		s.mu.Unlock()
		return nil, errRawNotARequest
	}
	s.pipe = true
	s.mu.Unlock()
	s.cond.Broadcast()
	return up, nil
}

// relayLine passes the last bytes of a client stream on before the
// connection goes away.
func (s *rawSession) relayLine(line []byte) {
	up, err := s.enterPipeMode()
	if err != nil {
		return
	}
	up.conn.SetWriteDeadline(time.Now().Add(s.p.rawCloseDelay()))
	up.conn.Write(line)
}

// awaitUpgrade hands the client side of the connection over to the protocol
// the origin switched to.
func (s *rawSession) awaitUpgrade(ex *rawExchange) error {
	s.conn.SetReadDeadline(time.Time{})
	uconn := <-ex.upgradec
	if uconn == nil {
		return nil
	}
	// Bytes the client sent before the switch was confirmed go first.
	if err := drainBuffer(uconn, s.br); err != nil {
		return err
	}
	// The origin side of the tunnel is closed by the response loop, which is
	// told here that the client is done.
	bufp := copyBufPool.Get().(*[]byte)
	defer copyBufPool.Put(bufp)
	if _, err := io.CopyBuffer(uconn, struct{ io.Reader }{s.conn}, *bufp); err != nil && err != io.EOF {
		log.Debugf("martian: closed upgrade tunnel: %v", err)
	}
	ex.tunneldone <- true
	return errClose
}

// shutdown runs when the client side is finished: the responses still on
// their way are sent, for a bounded time. What waits on an origin server
// after that is let go, and with it the goroutine and the connection.
func (s *rawSession) shutdown() {
	s.mu.Lock()
	s.closing = true
	ups := append([]*rawUpstream(nil), s.ups...)
	abort := s.abort
	s.mu.Unlock()
	s.cond.Broadcast()

	if abort || len(ups) == 0 {
		return
	}
	deadline := time.After(s.p.rawCloseDelay())
	for _, up := range ups {
		select {
		case <-up.done:
		case <-deadline:
		}
	}
	left := false
	for _, up := range ups {
		select {
		case <-up.done:
		default:
			left = true
			up.conn.Close()
		}
	}
	if !left {
		return
	}
	// Nothing of the session is to be used anymore.
	s.mu.Lock()
	s.abort = true
	s.mu.Unlock()
	s.cond.Broadcast()
}

// endSession ends the client side of the session once the last response was
// sent. The client is told so by the end of the read side of its connection.
// What it still sends is read and dropped: closing the connection outright
// could cut off, with a reset, a response the client has not read yet.
func (s *rawSession) endSession() {
	s.mu.Lock()
	s.closing = true
	s.mu.Unlock()
	s.cond.Broadcast()
	if cw, ok := asCloseWriter(s.conn); ok {
		cw.CloseWrite()
	}
	s.conn.SetReadDeadline(time.Now().Add(rawLinger))
}

func (s *rawSession) isClosing() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.closing || s.abort
}

// discard reads what the client still sends and throws it away.
func (s *rawSession) discard() error {
	s.conn.SetReadDeadline(time.Now().Add(rawLinger))
	io.Copy(io.Discard, s.br)
	return errClose
}

// abortSession tears the whole session down at once.
func (s *rawSession) abortSession() {
	s.mu.Lock()
	s.abort = true
	up := s.up
	s.mu.Unlock()
	s.cond.Broadcast()
	s.conn.Close()
	if up != nil {
		up.conn.Close()
	}
}
