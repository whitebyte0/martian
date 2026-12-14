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
	"errors"
	"io"
	"net"
	"os"
	"testing"
)

// thenErr is a reader that yields its data, and then its error.
type thenErr struct {
	data []byte
	err  error
}

func (r *thenErr) Read(p []byte) (int, error) {
	if len(r.data) == 0 {
		return 0, r.err
	}
	n := copy(p, r.data)
	r.data = r.data[n:]
	return n, nil
}

// A body that ends where the connection does is over when the connection is
// broken off too, as it is by an origin that closes with data it did not
// read. A deadline is not the end of anything, and a body of a given length
// that is not reached stays a broken one.
func TestBodyUntilTheConnectionEnds(t *testing.T) {
	broken := errors.New("connection reset by peer")
	cases := []struct {
		name  string
		data  string
		frame Frame
		err   error
		want  string // the content, when the body is whole
		fails bool
	}{
		{"read until the connection is broken off", "Hello", Frame{Kind: FramingUntilClose}, broken, "Hello", false},
		{"broken off before a byte of the body", "", Frame{Kind: FramingUntilClose}, broken, "", false},
		{"a deadline is not the end", "Hello", Frame{Kind: FramingUntilClose}, &net.OpError{Op: "read", Err: os.ErrDeadlineExceeded}, "", true},
		{"a length that is not reached", "Hello", Frame{Kind: FramingLength, Length: 8}, broken, "", true},
		{"chunks that are cut short", "5\r\nHello", Frame{Kind: FramingChunked}, broken, "", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b := NewBody(bufio.NewReader(&thenErr{data: []byte(tc.data), err: tc.err}), tc.frame)
			got, err := io.ReadAll(b)
			if tc.fails {
				if err == nil || b.Done() {
					t.Errorf("the body read as %q with error %v, want it to fail", got, err)
				}
				return
			}
			if err != nil || string(got) != tc.want || !b.Done() {
				t.Errorf("the body read as %q, %v, done %v; want %q, no error, done", got, err, b.Done(), tc.want)
			}
			if raw := b.TakeRaw(); string(raw) != tc.data {
				t.Errorf("the raw bytes are %q, want %q", raw, tc.data)
			}
		})
	}
}
