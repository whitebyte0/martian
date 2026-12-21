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
	"strings"
	"time"

	"github.com/whitebyte0/martian/v3/log"
	"github.com/whitebyte0/martian/v3/proxyutil"
	"github.com/whitebyte0/martian/v3/rawhttp"
)

// request handles one parsed request: it runs the request modifier, writes
// the request to an origin server and queues it for its response. A request
// that came to the proxy directly and names no URL in its request line is
// answered, not sent, unless a request before it on the connection said where
// the stream goes.
func (s *rawSession) request(h *rawhttp.Head, rl rawhttp.RequestLine, bodyDeadline time.Time) error {
	p := s.p
	major, minor, _ := http.ParseHTTPVersion(rl.Proto)
	frame := rawhttp.RequestFrame(h, major, minor)

	req := s.newRequest(h, rl, major, minor, frame)
	// newRequest leaves the URL without a host only for a request that names
	// none in its line and did not come through a tunnel. Where such a request
	// goes was said by the request that opened the stream of its client
	// connection, when there is one: it is written there, as it came. Its Host
	// field is not asked. With no stream to go with it is refused.
	noURL := !s.tunnel && req.URL.Host == ""
	refused := noURL && !s.hasStream()
	ctx := withSession(s.sess)
	req = req.WithContext(ctx.addToContext(req.Context()))
	ctx.Set(rawRequestHeadKey, h)

	ex := &rawExchange{req: req, head: h, base: rawhttp.SnapshotRequest(req), frame: frame}
	// The body of a request that is not sent is not read either.
	if !refused && (frame.Kind == rawhttp.FramingLength || frame.Kind == rawhttp.FramingChunked) {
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
	var target rawTarget
	if noURL {
		// The stream may have ended while the request was being read.
		var ok bool
		if target, ok = s.streamTarget(); !ok {
			return s.refuseRequest(ex)
		}
	} else {
		var err error
		if target, err = s.target(req); err != nil {
			return s.failRequest(ex, nil, err)
		}
	}
	s.planBody(ex)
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

// hasStream reports whether a request with a URL opened the stream of the
// client connection, to a connection to an origin server that is still open.
func (s *rawSession) hasStream() bool {
	_, ok := s.streamTarget()
	return ok
}

// streamTarget is where the stream of the client connection goes: the target
// of its connection to an origin server that is still open. ok is false when
// there is none.
func (s *rawSession) streamTarget() (t rawTarget, ok bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.up == nil || s.up.closed {
		return rawTarget{}, false
	}
	return s.up.target, true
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
	// What the origin sent before this request was written to the connection
	// is not its response.
	NewContext(ex.req).Set(rawStaleResponseKey, s.responseWaiting(up))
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
	up.sent++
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
	return s.answerLocally(ex, proxyutil.NewResponse(200, nil, ex.req), s.unsentHead(ex), false)
}

// answerLocally answers ex with res, a response that did not come from an
// origin server, and keeps the connection for a next request unless it cannot
// be: mustClose tells of a reason why the rest of the request will not be
// read. The request is not sent, and is still one a tap keeps: it is told with
// out, the head the request would have been written with.
func (s *rawSession) answerLocally(ex *rawExchange, res *http.Response, out []byte, mustClose bool) error {
	defer s.unsentTap(ex, out)()
	if err := s.p.resmod.ModifyResponse(res); err != nil {
		log.Errorf("martian: error modifying response: %v", err)
	}
	if s.sess.Hijacked() {
		return errClose
	}
	if mustClose || !ex.req.ProtoAtLeast(1, 1) || ex.closeAfter || res.Close || s.p.Closing() || s.p.CloseAfterReply {
		res.Close = true
	}
	if err := s.writeResponse(res, false); err != nil {
		return err
	}
	if res.Close {
		return errClose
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

// rawNoURLBody explains the answer to a request whose request line names no
// URL.
const rawNoURLBody = "The request was not sent: its request line names no URL.\n" +
	"\n" +
	"A request sent to a proxy says where it goes in its request line:\n" +
	"\n" +
	"    GET http://host/path HTTP/1.1\n" +
	"\n" +
	"The Host field does not say where a request is sent.\n"

// refuseRequest answers a request that came to the proxy directly and names
// no URL in its request line. The request is not sent and its body is not
// read, so the connection is closed after the answer rather than kept for a
// next request. The request is still one a tap keeps: it is told with the head
// as it came.
func (s *rawSession) refuseRequest(ex *rawExchange) error {
	log.Infof("martian: request not sent, its line names no URL: %q", ex.req.RequestURI)
	res := proxyutil.NewResponse(http.StatusBadRequest, strings.NewReader(rawNoURLBody), ex.req)
	s.p.warning(res.Header, errRawNoURL)
	return s.answerLocally(ex, res, ex.head.Raw, true)
}

// noURLResponse is the answer to bytes that came to the proxy directly and
// began with a request line that names no URL.
func (s *rawSession) noURLResponse() *http.Response {
	res := proxyutil.NewResponse(http.StatusBadRequest, strings.NewReader(rawNoURLBody), nil)
	s.p.warning(res.Header, errRawNoURL)
	return res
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
	res := s.p.errorResponse(ex.req, err)
	s.p.warning(res.Header, err)
	// A client that waits for 100 Continue before it sends the body would
	// never send it: the connection cannot be kept for a next request.
	return s.answerLocally(ex, res, out, expectsContinue(ex.head))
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
