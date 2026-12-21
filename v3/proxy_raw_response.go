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
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/whitebyte0/martian/v3/log"
	"github.com/whitebyte0/martian/v3/rawhttp"
	"github.com/whitebyte0/martian/v3/trafficshape"
	"golang.org/x/net/http/httpguts"
)

// rawUpstream is one connection to an origin server. Its queue holds, in the
// order they were written, the requests that did not get a response yet;
// responses are matched to them from the front.
type rawUpstream struct {
	target rawTarget
	conn   net.Conn
	br     *bufio.Reader
	tls    *tls.Conn
	queue  []*rawExchange
	closed bool
	sent   int // requests that were queued for the connection
	// reading is set while the goroutine of the connection may read br: until
	// then nobody else does, and the client side may look at the connection.
	reading bool
	// finished is set once the loop of the connection ended it.
	finished bool
	done     chan struct{} // closed when the connection is done
}

func (p *Proxy) rawUpstreamLoop(s *rawSession, up *rawUpstream) {
	for {
		next := p.rawServeUpstream(s, up)
		s.finishUpstream(up)
		if next == nil {
			return
		}
		up = next
	}
}

// rawServeUpstream reads the responses to the requests queued on up and sends
// them to the client, in order. It returns a new connection to keep serving
// on when a request was sent again, and nil when this one is done.
func (p *Proxy) rawServeUpstream(s *rawSession, up *rawUpstream) *rawUpstream {
	for {
		ex, relay := s.awaitExchange(up)
		if relay {
			s.relayFrom(up, nil)
			s.endSession()
			return nil
		}
		if ex == nil {
			return nil
		}

		line, term, err := rawhttp.Line(up.br)
		if err != nil {
			if len(line) == 0 {
				// The origin closed the connection, or broke it, without
				// answering: the usual end of an idle connection that was
				// just reused.
				next, rerr := s.retryClosed(up, ex)
				if next != nil {
					return next
				}
				s.dequeue(up, ex)
				if rerr != nil {
					err = rerr
				} else if err == io.EOF {
					err = io.ErrUnexpectedEOF
				}
				s.failExchange(ex, err)
				// The error response ends the connection, as it says.
				s.endSession()
				return nil
			}
			// This does not start a response: pass it on as it is.
			s.dequeue(up, ex)
			ex.signalUpgrade(nil)
			s.relayFrom(up, line)
			s.endSession()
			return nil
		}
		if _, ok := rawhttp.ParseStatusLine(line); !ok {
			s.dequeue(up, ex)
			ex.signalUpgrade(nil)
			s.relayFrom(up, append(line, term...))
			s.endSession()
			return nil
		}
		h, err := rawhttp.ReadHead(up.br, line, term, rawMaxHead)
		if err != nil {
			s.dequeue(up, ex)
			if h == nil {
				s.failExchange(ex, err)
			} else {
				ex.signalUpgrade(nil)
				s.relayFrom(up, h.Raw)
			}
			s.endSession()
			return nil
		}

		st, _ := rawhttp.ParseStatusLine(h.Start)
		if st.Code >= 100 && st.Code < 200 && st.Code != http.StatusSwitchingProtocols {
			// Informational responses go to the client as they came; the
			// final response is still owed.
			if err := s.writeClient(h.Raw); err != nil {
				log.Errorf("martian: got error while writing response back to client: %v", err)
				s.abortSession()
				return nil
			}
			continue
		}

		s.dequeue(up, ex)
		major, minor, _ := http.ParseHTTPVersion(st.Proto)
		frame := rawhttp.ResponseFrame(h, major, minor, ex.req.Method, st.Code)
		res, body := s.newResponse(up, ex, h, st, major, minor, frame)
		base := rawhttp.SnapshotResponse(res)
		NewContext(ex.req).Set(rawResponseHeadKey, h)

		if err := p.resmod.ModifyResponse(res); err != nil {
			log.Errorf("martian: error modifying response: %v", err)
		}
		if s.sess.Hijacked() {
			log.Debugf("martian: connection hijacked by response modifier")
			s.abortSession()
			return nil
		}

		// A body a modifier put in place of the original one decides the
		// framing headers before they are written. So does a change of the
		// framing of the original body: its content is written to match.
		var newBody io.Reader
		var fromOriginal bool
		if frame.Kind != rawhttp.FramingNone {
			before := rawhttp.StructFrame(base.ContentLength, base.TransferEncoding)
			newBody, _, res.TransferEncoding, fromOriginal = planNewBody(res.Body, body, before, res.ContentLength, res.TransferEncoding)
		}
		out := rawhttp.ResolveResponse(h, base, res)

		if st.Code == http.StatusSwitchingProtocols {
			s.switchProtocols(up, ex, res, out)
			return nil
		}
		if ex.upgrade {
			// The origin did not switch protocols: the client side goes on
			// reading requests instead of waiting for a 101.
			ex.signalUpgrade(nil)
		}

		closeAfter := ex.closeAfter || res.Close || p.Closing() || p.CloseAfterReply || !ex.req.ProtoAtLeast(1, 1)
		err = s.sendResponse(up, res, body, newBody, fromOriginal, out, closeAfter)
		if err != nil {
			log.Errorf("martian: got error while writing response back to client: %v", err)
			s.abortSession()
			return nil
		}
		switch {
		case frame.Kind == rawhttp.FramingUnknown && newBody == nil:
			// Where this response ends cannot be told: pass on the rest of
			// what the origin sends.
			s.relayFrom(up, nil)
			s.endSession()
			return nil
		case newBody == nil && body != nil && framingErr(body.Err()):
			// The framing of the response broke off, and what the origin sent
			// after it was passed on until its connection ended. The client's
			// connection cannot go on from there: it ends too, which is how
			// the client sees that the response was cut off.
			s.endSession()
			return nil
		case closeAfter || frame.Kind == rawhttp.FramingUntilClose ||
			newBody != nil && frame.Kind == rawhttp.FramingUnknown:
			s.endSession()
			return nil
		}
	}
}

// awaitExchange waits for the next request queued on up. relay is true when
// the client side is to be passed on untouched from now on.
func (s *rawSession) awaitExchange(up *rawUpstream) (ex *rawExchange, relay bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	up.reading = false
	for {
		switch {
		case s.abort:
			return nil, false
		case len(up.queue) > 0:
			up.reading = true
			return up.queue[0], false
		case up.closed:
			return nil, false
		case s.pipe:
			up.reading = true
			return nil, true
		case s.closing:
			return nil, false
		}
		s.cond.Wait()
	}
}

// dequeue takes a request off the queue of up: its response is being read.
func (s *rawSession) dequeue(up *rawUpstream, ex *rawExchange) {
	s.mu.Lock()
	if len(up.queue) > 0 && up.queue[0] == ex {
		up.queue = up.queue[1:]
	}
	ex.mu.Lock()
	ex.answered = true
	ex.mu.Unlock()
	s.mu.Unlock()
}

// retryClosed sends ex again on a new connection when the origin closed the
// old one without answering, as origins do with an idle connection that was
// just reused. It returns nil when the request was not sent again: with no
// error when it cannot be, and with the error when the attempt failed, for
// the caller to answer the request with, once.
func (s *rawSession) retryClosed(up *rawUpstream, ex *rawExchange) (*rawUpstream, error) {
	replay := ex.takeReplay()
	if replay == nil || !ex.replayable() || s.p.Closing() {
		return nil, nil
	}
	s.mu.Lock()
	only := len(up.queue) == 1
	s.mu.Unlock()
	if !only {
		return nil, nil
	}

	s.dequeue(up, ex)
	s.detach(up)

	// A new connection of its own: the one the session holds by now may
	// belong to a later request. This loop goes on serving it.
	next, err := s.dial(ex.req.Context(), ex.target)
	if err == nil {
		err = s.enqueue(next, ex)
	}
	if err == nil {
		_, err = next.conn.Write(replay)
	}
	if err != nil {
		if next != nil {
			next.conn.Close()
		}
		return nil, err
	}
	s.track(next)
	return next, nil
}

// failExchange answers a request whose response could not be read with an
// error response, and closes the connection after it.
func (s *rawSession) failExchange(ex *rawExchange, err error) {
	log.Errorf("martian: failed to round trip: %v", err)
	res := s.p.errorResponse(ex.req, err)
	s.p.warning(res.Header, err)
	res.Close = true
	if rerr := s.p.resmod.ModifyResponse(res); rerr != nil {
		log.Errorf("martian: error modifying response: %v", rerr)
	}
	ex.signalUpgrade(nil)
	if s.isClosing() {
		// The client was already told that the connection is over.
		return
	}
	s.writeResponse(res, true)
}

// finishUpstream ends a connection to an origin server. Requests on it that
// did not get a response are answered with an error response.
func (s *rawSession) finishUpstream(up *rawUpstream) {
	s.mu.Lock()
	if up.finished {
		s.mu.Unlock()
		return
	}
	up.finished = true
	up.closed = true
	queue := up.queue
	up.queue = nil
	if s.up == up {
		s.up = nil
	}
	for i, u := range s.ups {
		if u == up {
			s.ups = append(s.ups[:i], s.ups[i+1:]...)
			break
		}
	}
	s.mu.Unlock()
	s.cond.Broadcast()

	up.conn.Close()
	for _, ex := range queue {
		s.failExchange(ex, ErrUpstreamClosed)
	}
	if len(queue) > 0 {
		s.endSession()
	}
	close(up.done)
}

// sendResponse writes a response to the client: its head, then its body as it
// was read, or the body a modifier put in its place. fromOriginal tells that
// that body is the content of the original one, written with another framing.
func (s *rawSession) sendResponse(up *rawUpstream, res *http.Response, body *rawhttp.Body, newBody io.Reader, fromOriginal bool, out []byte, closeAfter bool) error {
	p := s.p
	s.wmu.Lock()
	defer s.wmu.Unlock()

	if p.WriteTimeout > 0 {
		s.conn.SetWriteDeadline(time.Now().Add(p.WriteTimeout))
	} else {
		s.conn.SetWriteDeadline(time.Time{})
	}
	// Bytes of the body that are already here go out behind the head, in the
	// same write as far as the buffer takes: they are not joined to it, which
	// would be a copy of the body.
	if _, err := s.bw.Write(out); err != nil {
		return err
	}
	if newBody == nil && body != nil {
		if _, err := s.bw.Write(body.TakeRaw()); err != nil {
			return err
		}
	}
	if err := s.bw.Flush(); err != nil {
		return err
	}

	if newBody != nil {
		werr := rawhttp.WriteBody(s.conn, newBody, rawhttp.StructFrame(res.ContentLength, res.TransferEncoding))
		if werr == nil && len(res.TransferEncoding) > 0 && res.TransferEncoding[0] == "chunked" {
			werr = rawhttp.WriteTrailer(s.conn, res.Trailer)
		}
		res.Body.Close()
		// The original body is not sent anymore. When its end is known it is
		// read, so that the connection stays in sync with the origin, unless
		// the new one is read from it.
		if body != nil && !fromOriginal && body.Frame().Kind != rawhttp.FramingUntilClose && body.Frame().Kind != rawhttp.FramingUnknown {
			body.Pump(io.Discard)
		}
		return werr
	}
	if body == nil {
		return nil
	}
	if body.Done() {
		return nil
	}
	if err := body.Pump(s.conn); err != nil {
		if !framingErr(body.Err()) {
			return err
		}
		// The framing of the response is broken from here on: pass on what
		// follows as it is.
		_, rerr := io.Copy(s.conn, up.br)
		return rerr
	}
	return nil
}

// switchProtocols sends a 101 response and then relays both directions of the
// connection as they are. The client side is read by the client loop, which
// waits for the connection when the request asked to switch protocols.
//
// When one side hangs up, the other is told so by the end of its read side,
// and what it still sends is passed on until it hangs up too.
func (s *rawSession) switchProtocols(up *rawUpstream, ex *rawExchange, res *http.Response, out []byte) {
	uconn, ok := res.Body.(io.ReadWriteCloser)
	if !ok {
		log.Errorf("martian: internal error: switching protocols response with non-writable body")
		ex.signalUpgrade(nil)
		s.endSession()
		return
	}
	if err := s.writeClient(out); err != nil {
		log.Errorf("martian: got error while writing response back to client: %v", err)
		// The client side must not keep waiting for the switch.
		ex.signalUpgrade(nil)
		s.endSession()
		return
	}

	name := upgradeType(res.Header)
	log.Debugf("martian: switched protocols, proxying %s traffic", name)
	inbound := make(chan bool, 1)
	go copySync("inbound "+name, s.conn, uconn, inbound)

	// The outbound direction ends when the client loop is done with the
	// client side; there is none when the request did not ask to switch.
	var outbound <-chan bool
	if ex.upgrade {
		outbound = ex.tunneldone
	}
	ex.signalUpgrade(uconn)

	// A side that does not hang up after the other one did is let go.
	delay := time.After(s.p.rawCloseDelay())
	select {
	case <-inbound:
		if cw, ok := asCloseWriter(s.conn); ok {
			cw.CloseWrite()
		}
		select {
		case <-outbound:
		case <-delay:
			s.conn.Close()
		}
	case <-outbound:
		if cw, ok := asCloseWriter(up.conn); ok {
			cw.CloseWrite()
		}
		select {
		case <-inbound:
		case <-delay:
			up.conn.Close()
		}
	}
	uconn.Close()
	log.Debugf("martian: closed %s tunnel", name)
}

// relayFrom writes prefix and everything the origin sends afterwards to the
// client as it is, until the origin closes the connection.
func (s *rawSession) relayFrom(up *rawUpstream, prefix []byte) {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	if len(prefix) > 0 {
		if _, err := s.conn.Write(prefix); err != nil {
			log.Errorf("martian: got error while writing response back to client: %v", err)
			return
		}
	}
	if _, err := io.Copy(s.conn, up.br); err != nil && err != io.EOF {
		log.Debugf("martian: failed to relay response: %v", err)
	}
}

// writeClient writes bytes of a response to the client and flushes them.
func (s *rawSession) writeClient(b []byte) error {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	if _, err := s.bw.Write(b); err != nil {
		return err
	}
	return s.bw.Flush()
}

// newRequest builds the request modifiers see from its raw head.
func (s *rawSession) newRequest(h *rawhttp.Head, rl rawhttp.RequestLine, major, minor int, frame rawhttp.Frame) *http.Request {
	hdr := h.Header()
	req := &http.Request{
		Method:     rl.Method,
		URL:        parseTarget(rl.Target),
		Proto:      rl.Proto,
		ProtoMajor: major,
		ProtoMinor: minor,
		Header:     hdr,
		Body:       http.NoBody,
		RequestURI: rl.Target,
	}
	// What net/http makes of the framing headers, for the modifiers. A
	// modifier that sets ContentLength from the body it read, as body
	// filters do, must leave a request it did not change as it was.
	switch frame.Kind {
	case rawhttp.FramingChunked:
		req.TransferEncoding = []string{"chunked"}
		req.ContentLength = -1
	case rawhttp.FramingUnknown:
		req.TransferEncoding = frame.TransferEncoding
		req.ContentLength = -1
	case rawhttp.FramingLength:
		req.ContentLength = frame.Length
	}
	// Host is not a header of the request: the authority of an absolute
	// target comes first, the Host field second. A Host field that runs on
	// past a bare CR ends there: no host has a CR in it.
	req.Host = req.URL.Host
	if req.Host == "" {
		req.Host = hostAuthority(hdr.Get("Host"))
	}
	delete(hdr, "Host")
	req.Close = messageCloses(hdr, major, minor)

	// Inside a tunnel the target is a path: the request goes to its Host
	// field. A request that came to the proxy directly and names no URL is
	// not sent there; nothing of it is taken for where it would go.
	if req.URL.Host == "" && s.tunnel {
		req.URL.Host = req.Host
	}
	if req.URL.Scheme == "" {
		req.URL.Scheme = "http"
		if s.tls != nil {
			req.URL.Scheme = "https"
		}
	} else if req.URL.Scheme == "http" && s.tls != nil && !s.p.AllowHTTP {
		log.Infof("martian: forcing HTTPS inside secure session")
		req.URL.Scheme = "https"
	}
	req.RemoteAddr = s.conn.RemoteAddr().String()
	if s.tls != nil {
		s.sess.MarkSecure()
		cs := s.tls.ConnectionState()
		req.TLS = &cs
	}
	return req
}

// newResponse builds the response modifiers see from its raw head. It also
// returns the body the response is read from, when there is one.
func (s *rawSession) newResponse(up *rawUpstream, ex *rawExchange, h *rawhttp.Head, st rawhttp.StatusLine, major, minor int, frame rawhttp.Frame) (*http.Response, *rawhttp.Body) {
	res := &http.Response{
		Status:     st.Status,
		StatusCode: st.Code,
		Proto:      st.Proto,
		ProtoMajor: major,
		ProtoMinor: minor,
		Header:     h.Header(),
		Request:    ex.req,
		Body:       http.NoBody,
		Close:      messageCloses(h.Header(), major, minor),
	}
	if up.tls != nil {
		cs := up.tls.ConnectionState()
		res.TLS = &cs
	}
	if st.Code == http.StatusSwitchingProtocols {
		// Whatever follows the response belongs to the new protocol.
		res.ContentLength = -1
		res.Body = &rawConnBody{conn: up.conn, br: up.br}
		return res, nil
	}

	var body *rawhttp.Body
	switch frame.Kind {
	case rawhttp.FramingLength:
		body = rawhttp.NewBody(up.br, frame)
		res.ContentLength = frame.Length
	case rawhttp.FramingChunked:
		body = rawhttp.NewBody(up.br, frame)
		res.TransferEncoding = []string{"chunked"}
		res.ContentLength = -1
		res.Trailer = announcedTrailers(h)
		body.SetTrailer(res.Trailer)
	case rawhttp.FramingUntilClose:
		body = rawhttp.NewBody(up.br, frame)
		res.ContentLength = -1
		res.Close = true
	case rawhttp.FramingUnknown:
		res.TransferEncoding = frame.TransferEncoding
		res.ContentLength = -1
	default:
		if ex.req.Method == http.MethodHead {
			// What a response to HEAD declares as its body comes from the
			// next response, if at all: there is nothing to read here.
			res.ContentLength = frame.ContentLength
		} else {
			// 204 and 304 responses have no body whatever they declare.
			res.ContentLength = 0
		}
	}
	if body != nil {
		res.Body = body
	}
	return res, body
}

// rawConnBody is the body of a 101 response: the switched connection.
type rawConnBody struct {
	conn net.Conn
	br   *bufio.Reader
}

func (b *rawConnBody) Read(p []byte) (int, error)  { return b.br.Read(p) }
func (b *rawConnBody) Write(p []byte) (int, error) { return b.conn.Write(p) }
func (b *rawConnBody) Close() error                { return b.conn.Close() }

// tlsConn returns the TLS connection conn carries, if it is one.
func tlsConn(conn net.Conn) (*tls.Conn, bool) {
	if tc, ok := conn.(*tls.Conn); ok {
		return tc, true
	}
	if ts, ok := conn.(*trafficshape.Conn); ok {
		tc, ok := ts.GetWrappedConn().(*tls.Conn)
		return tc, ok
	}
	return nil, false
}

// absoluteForm rewrites the request line of out to absolute-form. out starts
// with the request line and its terminator.
func absoluteForm(out []byte, req *http.Request, t rawTarget) []byte {
	i := bytes.IndexByte(out, '\n')
	if i < 0 {
		return out
	}
	// line includes the "\r" of a "\r\n" terminator: it is written back as it is.
	line := out[:i]
	sp1 := bytes.IndexByte(line, ' ')
	sp2 := bytes.LastIndexByte(line, ' ')
	if sp1 < 0 || sp1 == sp2 || line[sp1+1] != '/' {
		return out
	}
	// The line is written with the authority of the URL. A request that came
	// without one goes where the stream of its client connection goes, and is
	// written with the authority of that; its Host field is not asked.
	host := req.URL.Host
	if host == "" {
		host = t.addr
	}
	absolute := append([]byte{}, line[:sp1+1]...)
	absolute = append(absolute, t.scheme+"://"+host...)
	absolute = append(absolute, line[sp1+1:]...)
	return append(absolute, out[i:]...)
}

// announcedTrailers returns the trailer fields a message head announces.
func announcedTrailers(h *rawhttp.Head) http.Header {
	values := h.Header()["Trailer"]
	if len(values) == 0 {
		return nil
	}
	trailer := make(http.Header)
	for _, v := range values {
		for _, key := range strings.Split(v, ",") {
			if key = http.CanonicalHeaderKey(strings.TrimSpace(key)); key != "" {
				trailer[key] = nil
			}
		}
	}
	return trailer
}

// messageCloses reports whether the header fields ask to close the connection
// after the message.
func messageCloses(h http.Header, major, minor int) bool {
	conn := h["Connection"]
	if httpguts.HeaderValuesContainsToken(conn, "close") {
		return true
	}
	if major == 1 && minor == 0 {
		return !httpguts.HeaderValuesContainsToken(conn, "keep-alive")
	}
	return false
}

// expectsContinue reports whether the request head asks for a 100 Continue
// response before the body is sent.
func expectsContinue(h *rawhttp.Head) bool {
	return httpguts.HeaderValuesContainsToken(h.Header()["Expect"], "100-continue")
}

// parseTarget parses a request target the way net/http does, and falls back to
// whatever can be parsed: a request with a target net/http rejects must still
// reach the modifiers. An absolute target with something in it that does not
// parse still says where the request goes: it keeps its scheme and authority,
// and what follows the authority is the path, as it is written.
func parseTarget(target string) *url.URL {
	if u, err := url.ParseRequestURI(target); err == nil {
		return u
	}
	if target == "*" {
		return &url.URL{Path: "*"}
	}
	u, err := url.Parse(target)
	if err == nil {
		return u
	}
	if rest, ok := restOfAbsoluteTarget(target); ok {
		if u, err := url.ParseRequestURI(target[:len(target)-len(rest)]); err == nil && u.Host != "" {
			switch {
			case rest == "" || rest[0] == '/':
				u.Path = rest
			case rest[0] == '?':
				u.RawQuery = rest[1:]
			default:
				u.Fragment = rest[1:]
			}
			return u
		}
	}
	return &url.URL{Path: target}
}

// restOfAbsoluteTarget returns what follows the authority of an absolute
// target: its path, with the query or fragment it ends in. ok is false when
// the target has no scheme.
func restOfAbsoluteTarget(target string) (rest string, ok bool) {
	i := strings.Index(target, "://")
	if i <= 0 {
		return "", false
	}
	rest = target[i+3:]
	j := strings.IndexAny(rest, "/?#")
	if j < 0 {
		return "", true
	}
	return rest[j:], true
}
