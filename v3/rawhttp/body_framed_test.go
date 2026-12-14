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
	"io"
	"testing"
)

// Framed tells the raw bytes a body read, and which of them are whole units
// of its body.
func TestBodyFramed(t *testing.T) {
	cases := []struct {
		name   string
		raw    string
		frame  Frame
		read   int64
		framed int64
	}{
		{"whole chunked body with a trailer", "5\r\nhello\r\n0\r\nx-a: 1\r\n\r\n", Frame{Kind: FramingChunked}, 23, 23},
		{"broken chunk size", "5\r\nhello\r\nzz\r\nrest", Frame{Kind: FramingChunked}, 14, 10},
		{"chunk cut short", "5\r\nhel", Frame{Kind: FramingChunked}, 6, 0},
		{"no end of chunk", "5\r\nhelloX", Frame{Kind: FramingChunked}, 9, 0},
		{"length", "hello", Frame{Kind: FramingLength, Length: 5}, 5, 5},
		{"length cut short", "hel", Frame{Kind: FramingLength, Length: 5}, 3, 3},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b := NewBody(bufio.NewReader(bytes.NewReader([]byte(tc.raw))), tc.frame)
			if _, err := io.ReadAll(b); err == nil && !b.Done() {
				t.Fatal("the body did not end well and did not say so")
			}
			read, framed := b.Framed()
			if read != tc.read || framed != tc.framed {
				t.Errorf("Framed() = %d, %d, want %d, %d", read, framed, tc.read, tc.framed)
			}
		})
	}
}
