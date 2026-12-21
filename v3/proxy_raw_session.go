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
	"io"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/whitebyte0/martian/v3/log"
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
	// errRawNoURL is what a request is answered with that came to the proxy
	// directly and names no URL in its request line.
	errRawNoURL = errors.New("martian: the request line names no URL")
)

// ErrUpstreamClosed is the error a request is answered with when the
// connection to the origin server ended before its response came.
var ErrUpstreamClosed = errors.New("martian: upstream connection closed")

// handleTunnel serves a connection that was made by CONNECT: what the client
// sends through it is written to an origin server.
func (p *Proxy) handleTunnel(ctx *Context, conn net.Conn, brw *bufio.ReadWriter) error {
	if !p.RawHTTP {
		return p.handle(ctx, conn, brw)
	}
	// handle makes the Context of a connection from its session alone; the
	// mark is put on that one.
	ctx = withSession(ctx.Session())
	ctx.Set(rawTunnelKey, true)
	return p.handleRaw(ctx, conn, brw)
}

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
	_, s.tunnel = ctx.Get(rawTunnelKey)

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
	// tunnel is set on a connection that was made by CONNECT, with or without
	// TLS: its requests are written the way a client writes them to an origin
	// server, with a path for a target.
	tunnel bool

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
			line, term, err = readStartLine(conn, br, hdrDeadline, s.grace())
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
	rawRequestHeadKey   = "martian.rawRequestHead"
	rawResponseHeadKey  = "martian.rawResponseHead"
	rawStaleResponseKey = "martian.rawStaleResponse"
	// rawTunnelKey marks the Context of a connection that was made by
	// CONNECT. See Proxy.handleTunnel.
	rawTunnelKey = "martian.rawTunnel"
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

// RawResponseStale reports whether, in raw mode, something the origin server
// sent was already waiting on the connection when the request of res was
// written to it: the response was not made for that request, but for an
// earlier one. That is what the response to a request smuggled past the proxy
// looks like, and a response the proxy did not read with the request it
// belonged to. The proxy would otherwise hand it to the next request as that
// request's response.
//
// A connection is only looked at when it served a request before and nothing
// is being read from it, so a request sent behind another on the same
// connection, before that one's response came, is not told apart. The look
// is made only when Proxy.RawStaleCheck is set.
func RawResponseStale(res *http.Response) bool {
	if res.Request == nil {
		return false
	}
	ctx := NewContext(res.Request)
	if ctx == nil {
		return false
	}
	stale, _ := ctx.Get(rawStaleResponseKey)
	return stale == true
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
func readStartLine(conn net.Conn, br *bufio.Reader, deadline time.Time, grace time.Duration) (line, term []byte, err error) {
	wait := deadline
	if grace > 0 {
		if d := time.Now().Add(rawPollInterval); wait.IsZero() || d.Before(wait) {
			wait = d
		}
	}
	if err = conn.SetReadDeadline(wait); err != nil {
		return nil, nil, err
	}

	line, term, err = rawhttp.Line(br)
	switch {
	case err == nil:
		return line, term, nil
	case len(line) == 0:
		if isTimeout(err) && (deadline.IsZero() || time.Now().Before(deadline)) {
			return nil, nil, errRawIdle
		}
	case isTimeout(err) && grace > 0:
		return restOfLine(conn, br, line, time.Now().Add(grace))
	}
	return line, nil, err
}

// restOfLine waits, until limit, for the end of a line of which the first
// bytes were read.
func restOfLine(conn net.Conn, br *bufio.Reader, first []byte, limit time.Time) (line, term []byte, err error) {
	line = append([]byte{}, first...)
	for {
		until := limit
		if d := time.Now().Add(rawPollInterval); d.Before(until) {
			until = d
		}
		if err = conn.SetReadDeadline(until); err != nil {
			return line, nil, err
		}
		var more []byte
		more, term, err = rawhttp.Line(br)
		line = append(line, more...)
		switch {
		case err == nil:
			return line, term, nil
		case isTimeout(err) && time.Now().Before(limit):
			// Keep waiting for the rest.
		case isTimeout(err):
			return line, nil, errRawGraceElapsed
		default:
			return line, nil, err
		}
	}
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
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
