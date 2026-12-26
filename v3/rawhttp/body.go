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
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"strings"
	"sync"
)

// ErrMalformedChunk is returned by Body.Read when the chunked coding of a
// body cannot be parsed.
var ErrMalformedChunk = errors.New("rawhttp: malformed chunked encoding")

const (
	stChunkSize = iota
	stChunkData
	stChunkEnd
	stTrailer
)

var bufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 32*1024)
		return &b
	},
}

// Body reads a message body without changing the bytes it consumes.
//
// Read returns the content of the body the way net/http does, with the chunked
// coding removed. The raw bytes that were read are retained until TakeRaw
// takes them, so a caller can hand exactly those bytes to the next hop while
// it also lets a modifier look at the content.
type Body struct {
	br      *bufio.Reader
	frame   Frame
	n       int64        // bytes left of a FramingLength body
	raw     bytes.Buffer // raw bytes read and not yet taken
	state   int
	csize   uint64 // bytes left of the current chunk
	trailer http.Header
	nread   int64 // content bytes returned by Read
	nraw    int64 // raw bytes read, framing included
	framed  int64 // nraw at the end of the last whole chunk of the body
	eof     bool
	err     error
	cut     bool // the connection ended, or broke off, before the body was whole
}

// maxPresized is the greatest declared length of a body that its length is
// taken for when room is made for its bytes. A length is the sender's word:
// a body that never comes costs that much, and no more.
const maxPresized = 1 << 20

// NewBody returns a Body that reads the body framed by frame from br.
func NewBody(br *bufio.Reader, frame Frame) *Body {
	return &Body{br: br, frame: frame, n: frame.Length, state: stChunkSize}
}

// Frame returns the framing the body was created with.
func (b *Body) Frame() Frame { return b.frame }

// Read reads the content of the body. It returns io.EOF at the end of the
// body, and an error without reaching the end when the framing is broken. A
// body that ends where the connection does is over when the connection is
// broken off as well: what was read is all there is of it.
func (b *Body) Read(p []byte) (int, error) {
	if b.err != nil {
		return 0, b.err
	}
	if b.eof {
		return 0, io.EOF
	}
	if len(p) == 0 {
		return 0, nil
	}
	switch b.frame.Kind {
	case FramingChunked:
		return b.readChunked(p)
	case FramingLength, FramingUntilClose:
		return b.readPlain(p)
	default:
		b.eof = true
		return 0, io.EOF
	}
}

func (b *Body) readPlain(p []byte) (int, error) {
	if b.frame.Kind == FramingLength {
		if b.n <= 0 {
			b.eof = true
			return 0, io.EOF
		}
		if int64(len(p)) > b.n {
			p = p[:b.n]
		}
	}
	n, err := b.br.Read(p)
	if n > 0 {
		if b.frame.Kind == FramingLength && b.frame.Length <= maxPresized && b.raw.Len() > 0 {
			// The bytes read before are still here: the body is being read
			// whole. Room for the rest of it is made at once, going by its
			// length, instead of being made as the bytes outgrow it.
			b.raw.Grow(max(int(b.frame.Length)-b.raw.Len(), 0))
		}
		b.raw.Write(p[:n])
		b.nraw += int64(n)
		b.framed = b.nraw
		b.n -= int64(n)
		b.nread += int64(n)
	}
	switch {
	case err == io.EOF:
		b.eof = true
		if b.frame.Kind == FramingLength && b.n > 0 {
			// The connection closed with bytes of the body missing.
			b.err, b.cut = io.ErrUnexpectedEOF, true
			return n, b.err
		}
	case err != nil && b.frame.Kind == FramingUntilClose && !timedOut(err):
		// An origin that closes with data it did not read has its connection
		// broken off rather than closed. The body it sent is none the less
		// all there as far as can be told: only the connection says it may
		// not be, which is what Truncated reports.
		b.eof, b.cut = true, true
		err = io.EOF
	case err != nil:
		b.err, b.cut = err, cutOff(err)
	}
	return n, err
}

// cutOff reports whether err says that the connection a body was read from
// ended, or broke off, before the body was whole. A broken chunked coding is
// the sender's doing, and a deadline is the reader's: neither cuts a body
// off.
func cutOff(err error) bool {
	return !errors.Is(err, ErrMalformedChunk) && !timedOut(err)
}

// timedOut reports whether err says that a deadline passed, which ends
// nothing on its own.
func timedOut(err error) bool {
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

func (b *Body) readChunked(p []byte) (int, error) {
	for {
		switch b.state {
		case stChunkSize:
			line, err := b.readLine()
			if err != nil {
				return b.fail(unexpectedEOF(err))
			}
			size, ok := parseChunkSize(line)
			if !ok {
				return b.fail(ErrMalformedChunk)
			}
			if size == 0 {
				b.state = stTrailer
				continue
			}
			b.csize, b.state = size, stChunkData
		case stChunkData:
			if uint64(len(p)) > b.csize {
				p = p[:b.csize]
			}
			n, err := b.br.Read(p)
			if n > 0 {
				b.raw.Write(p[:n])
				b.nraw += int64(n)
				b.csize -= uint64(n)
				b.nread += int64(n)
			}
			if err == io.EOF {
				return b.fail(io.ErrUnexpectedEOF)
			}
			if err != nil {
				return b.fail(err)
			}
			if b.csize == 0 {
				b.state = stChunkEnd
			}
			return n, nil
		case stChunkEnd:
			if err := b.skipChunkEnd(); err != nil {
				return b.fail(err)
			}
			// The chunk is whole: its bytes belong to the body as it was.
			b.framed = b.nraw
			b.state = stChunkSize
		case stTrailer:
			line, err := b.readLine()
			if err != nil {
				return b.fail(unexpectedEOF(err))
			}
			if len(line) == 0 {
				b.eof = true
				b.framed = b.nraw
				return 0, io.EOF
			}
			if name, value, ok := parseField(line); ok {
				key := http.CanonicalHeaderKey(string(name))
				if b.trailer == nil {
					b.trailer = make(http.Header)
				}
				b.trailer[key] = append(b.trailer[key], string(value))
			}
		}
	}
}

func (b *Body) fail(err error) (int, error) {
	b.err, b.cut = err, cutOff(err)
	return 0, err
}

// maxChunkLine bounds the length of a chunk-size or trailer line. A longer
// one makes the body a broken one: nothing of the body can be passed on
// while the line grows, so it is not waited for.
const maxChunkLine = 64 << 10

// readLine reads a line and appends it, terminator included, to the raw
// bytes. The returned line is only valid until the body is read again.
func (b *Body) readLine() ([]byte, error) {
	start := b.raw.Len()
	for {
		frag, err := b.br.ReadSlice('\n')
		b.raw.Write(frag)
		b.nraw += int64(len(frag))
		switch {
		case err == bufio.ErrBufferFull:
			if b.raw.Len()-start > maxChunkLine {
				return nil, ErrMalformedChunk
			}
			continue
		case err != nil:
			return nil, err
		}
		line := b.raw.Bytes()[start:]
		if len(line) >= 2 && line[len(line)-2] == '\r' {
			line = line[:len(line)-2]
		} else {
			line = line[:len(line)-1]
		}
		return line, nil
	}
}

func (b *Body) skipChunkEnd() error {
	c, err := b.br.ReadByte()
	if err != nil {
		return unexpectedEOF(err)
	}
	b.raw.WriteByte(c)
	b.nraw++
	if c == '\n' {
		return nil
	}
	if c != '\r' {
		return ErrMalformedChunk
	}
	c, err = b.br.ReadByte()
	if err != nil {
		return unexpectedEOF(err)
	}
	b.raw.WriteByte(c)
	b.nraw++
	if c != '\n' {
		return ErrMalformedChunk
	}
	return nil
}

func parseChunkSize(line []byte) (uint64, bool) {
	line, _, _ = bytes.Cut(bytes.TrimRight(line, " \t"), []byte(";"))
	line = bytes.Trim(line, " \t")
	if len(line) == 0 || len(line) > 16 {
		return 0, false
	}
	var n uint64
	for _, c := range line {
		var d uint64
		switch {
		case c >= '0' && c <= '9':
			d = uint64(c - '0')
		case c >= 'a' && c <= 'f':
			d = uint64(c-'a') + 10
		case c >= 'A' && c <= 'F':
			d = uint64(c-'A') + 10
		default:
			return 0, false
		}
		n = n<<4 | d
	}
	return n, true
}

func unexpectedEOF(err error) error {
	if err == io.EOF {
		return io.ErrUnexpectedEOF
	}
	return err
}

// TakeRaw returns the raw bytes read from the body since the last call and
// forgets them. The slice is only valid until the body is read again.
func (b *Body) TakeRaw() []byte {
	return b.raw.Next(b.raw.Len())
}

// RawCopy returns a copy of the raw bytes read from the body since the last
// TakeRaw, with their framing. A modifier that keeps what the origin sent
// takes a copy: the bytes themselves are written on by the proxy, and only it
// takes them.
func (b *Body) RawCopy() []byte {
	return bytes.Clone(b.raw.Bytes())
}

// Done reports whether the end of the body was reached.
func (b *Body) Done() bool { return b.eof && b.err == nil }

// Err returns the error that stopped the body, if any.
func (b *Body) Err() error { return b.err }

// Framed reports how many raw bytes were read from the body, framing included,
// and how many of them belong to whole units of it: whole chunks, or the whole
// body when it ended well. The bytes in between are what was read of the chunk
// the body broke off in.
func (b *Body) Framed() (read, framed int64) { return b.nraw, b.framed }

// Truncated reports whether the body was cut off: the connection it was read
// from ended, or broke off, before the body was whole. A body that ends with
// the connection can only tell that the connection broke off rather than
// being closed, not whether bytes of it are missing. A chunked coding that is
// malformed is not a body cut off, and neither is a read that stopped at a
// deadline.
func (b *Body) Truncated() bool { return b.cut }

// Trailer returns the trailer fields read after a chunked body.
func (b *Body) Trailer() http.Header { return b.trailer }

// SetTrailer sets the map the trailer fields of a chunked body are added to.
func (b *Body) SetTrailer(h http.Header) { b.trailer = h }

// RawLen returns how many raw bytes were read from the body and not taken yet.
func (b *Body) RawLen() int { return b.raw.Len() }

// Decoded returns the content read from the body so far. It must be called
// before any of the raw bytes are taken, and it is only good until the body
// is read again: the content of a body that is not chunked is given as it is
// kept, which is the raw bytes, not a copy of them.
func (b *Body) Decoded() []byte {
	raw := b.raw.Bytes()
	switch b.frame.Kind {
	case FramingChunked:
		var content bytes.Buffer
		content.Grow(int(b.nread))
		io.Copy(&content, &Body{br: bufio.NewReader(bytes.NewReader(raw)), frame: b.frame, state: stChunkSize})
		return content.Bytes()
	case FramingLength:
		return raw[:min(b.nread, int64(len(raw)))]
	default:
		return raw
	}
}

// Pump forwards the rest of the body to w as it is read. It returns nil when
// the end of the body is reached and the error that stopped it otherwise. In
// both cases every byte read so far has been written.
func (b *Body) Pump(w io.Writer) error {
	bufp := bufPool.Get().(*[]byte)
	defer bufPool.Put(bufp)
	for idle := 0; ; {
		n, err := b.Read(*bufp)
		if raw := b.TakeRaw(); len(raw) > 0 {
			if _, werr := w.Write(raw); werr != nil {
				return werr
			}
		}
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		if n == 0 {
			if idle++; idle > 1000 {
				return io.ErrNoProgress
			}
		} else {
			idle = 0
		}
	}
}

// Close is a no-op: the bytes of the body are forwarded whether or not a
// modifier closes it.
func (b *Body) Close() error { return nil }

// StructFrame is the framing net/http would use to write a message with the
// given Content-Length and TransferEncoding fields.
func StructFrame(contentLength int64, transferEncoding []string) Frame {
	f := Frame{ContentLength: contentLength, TransferEncoding: transferEncoding}
	switch {
	case len(transferEncoding) > 0 && transferEncoding[0] == "chunked":
		f.Kind = FramingChunked
	case len(transferEncoding) > 0:
		f.Kind = FramingUnknown
	case contentLength >= 0:
		f.Kind, f.Length = FramingLength, contentLength
	default:
		f.Kind = FramingChunked
	}
	return f
}

// WriteBody writes the content of body to w with the given framing. After a
// chunked body only the last chunk is written; trailers and the final empty
// line are up to the caller.
func WriteBody(w io.Writer, body io.Reader, frame Frame) error {
	switch frame.Kind {
	case FramingNone:
		return nil
	case FramingLength:
		// Hide WriterTo so that a long body is not read into memory at once.
		n, err := io.CopyN(w, struct{ io.Reader }{body}, frame.Length)
		if err == io.EOF {
			return fmt.Errorf("rawhttp: Content-Length %d with body length %d", frame.Length, n)
		}
		if err != nil {
			return err
		}
		_, err = io.Copy(io.Discard, body)
		return err
	case FramingChunked:
		cw := httputil.NewChunkedWriter(w)
		bufp := bufPool.Get().(*[]byte)
		defer bufPool.Put(bufp)
		_, err := io.CopyBuffer(cw, struct{ io.Reader }{body}, *bufp)
		if err != nil {
			return err
		}
		return cw.Close()
	default:
		_, err := io.Copy(w, body)
		return err
	}
}

// WriteTrailer writes trailer fields followed by the empty line that ends a
// chunked body.
func WriteTrailer(w io.Writer, trailer http.Header) error {
	if err := trailer.Write(w); err != nil {
		return err
	}
	_, err := io.WriteString(w, "\r\n")
	return err
}

func equalStrings(a, b []string) bool {
	return len(a) == len(b) && strings.Join(a, "\x00") == strings.Join(b, "\x00")
}
