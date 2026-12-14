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

// Package rawhttp reads HTTP/1.x messages without changing their bytes.
//
// net/http parses headers into a map, which loses their order, case and
// spacing, and rejects malformed messages. This package keeps the bytes a
// message was read from so that a message nobody edited can be forwarded as
// it was received, and exposes just enough structure to find message
// boundaries and to apply edits.
package rawhttp

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"net/http"
)

// ErrTooLarge is returned when a message head exceeds the size limit.
var ErrTooLarge = errors.New("rawhttp: head too large")

var (
	crlf = []byte("\r\n")
	lf   = []byte("\n")
)

// Field is one header field of a message head as it appeared on the wire.
type Field struct {
	// Line is the raw text of the field without its final line terminator. A
	// field that spans several folded lines includes the embedded terminators.
	Line []byte
	// Term is the line terminator that ended the field on the wire.
	Term []byte
	// Name is the raw field name: the bytes before the first colon, not
	// trimmed. It is the whole Line when the line has no colon.
	Name []byte
	// Value is the field value with surrounding whitespace removed. Folded
	// continuation lines are joined to it with a single space.
	Value []byte
	// Malformed reports that the line has no colon.
	Malformed bool
}

// Head is the start line and the header fields of an HTTP/1.x message.
type Head struct {
	// Raw holds the exact bytes of the head: start line, header fields and
	// the terminating empty line.
	Raw []byte
	// Start is the start line without its terminator, and Term that
	// terminator.
	Start []byte
	Term  []byte
	// End is the terminator of the empty line that ends the head.
	End []byte
	// Fields holds the header fields in wire order.
	Fields []Field

	header http.Header
	index  map[string][]int
}

// Line reads one line from r and returns it without the terminator, which is
// returned separately. Both "\r\n" and "\n" end a line; a lone "\r" is an
// ordinary byte.
//
// At EOF it returns io.EOF when nothing was read, and the partial line
// together with the error otherwise.
func Line(r *bufio.Reader) (line, term []byte, err error) {
	var buf []byte
	for {
		frag, ferr := r.ReadSlice('\n')
		switch ferr {
		case nil:
			return splitLine(append(buf, frag...))
		case bufio.ErrBufferFull:
			buf = append(buf, frag...)
		default:
			if len(buf) == 0 && len(frag) == 0 {
				return nil, nil, ferr
			}
			return append(buf, frag...), nil, ferr
		}
	}
}

func splitLine(raw []byte) (line, term []byte, err error) {
	if len(raw) >= 2 && raw[len(raw)-2] == '\r' {
		return bytes.Clone(raw[:len(raw)-2]), crlf, nil
	}
	return bytes.Clone(raw[:len(raw)-1]), lf, nil
}

// ReadHead reads the header fields that follow a start line that has already
// been read. start is the start line without its terminator and term is that
// terminator. maxSize bounds the size of the whole head.
//
// The head ends at the first empty line. Nothing in it is rejected: a line
// without a colon is kept as a malformed field and a line that starts with a
// space or tab continues the previous field.
//
// When the stream ends before the head is complete the error is returned
// together with the part of the head that was read.
func ReadHead(r *bufio.Reader, start, term []byte, maxSize int64) (*Head, error) {
	h := &Head{Start: bytes.Clone(start), Term: bytes.Clone(term)}
	h.Raw = append(h.Raw, h.Start...)
	h.Raw = append(h.Raw, h.Term...)
	for {
		if int64(len(h.Raw)) > maxSize {
			return nil, ErrTooLarge
		}
		line, t, err := Line(r)
		if err != nil {
			if err == io.EOF {
				err = io.ErrUnexpectedEOF
			}
			return h, err
		}
		if int64(len(h.Raw)+len(line)+len(t)) > maxSize {
			return nil, ErrTooLarge
		}
		h.Raw = append(h.Raw, line...)
		h.Raw = append(h.Raw, t...)
		if len(line) == 0 {
			h.End = bytes.Clone(t)
			return h, nil
		}
		h.addField(line, t)
	}
}

func (h *Head) addField(line, term []byte) {
	if len(line) > 0 && (line[0] == ' ' || line[0] == '\t') && len(h.Fields) > 0 {
		f := &h.Fields[len(h.Fields)-1]
		f.Line = append(f.Line, f.Term...)
		f.Line = append(f.Line, line...)
		f.Term = bytes.Clone(term)
		if v := trimOWS(line); len(v) > 0 {
			f.Value = append(f.Value, ' ')
			f.Value = append(f.Value, v...)
		}
		return
	}

	f := Field{Line: bytes.Clone(line), Term: bytes.Clone(term)}
	if name, value, ok := parseField(line); ok {
		f.Name = name
		f.Value = bytes.Clone(value)
	} else {
		f.Name = f.Line
		f.Malformed = true
	}
	h.Fields = append(h.Fields, f)
}

// Header returns the header fields as an http.Header. Field names are
// canonicalized the way net/http does, values are trimmed, and every field of
// the head is present, including Host, Content-Length and Transfer-Encoding.
// The map is built once; later calls return the same map.
func (h *Head) Header() http.Header {
	if h.header == nil {
		h.header = make(http.Header)
		h.index = make(map[string][]int)
		for i := range h.Fields {
			f := &h.Fields[i]
			if f.Malformed {
				continue
			}
			key := http.CanonicalHeaderKey(string(f.Name))
			h.header[key] = append(h.header[key], string(f.Value))
			h.index[key] = append(h.index[key], i)
		}
	}
	return h.header
}

// FieldsWith returns the raw fields stored under the canonical key.
func (h *Head) FieldsWith(key string) []*Field {
	h.Header()
	var out []*Field
	for _, i := range h.index[key] {
		out = append(out, &h.Fields[i])
	}
	return out
}

func parseField(line []byte) (name, value []byte, ok bool) {
	c := bytes.IndexByte(line, ':')
	if c < 0 {
		return nil, nil, false
	}
	return line[:c], trimOWS(line[c+1:]), true
}

func trimOWS(b []byte) []byte {
	return bytes.Trim(b, " \t")
}
