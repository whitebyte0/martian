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
	"fmt"
	"io"
	"net"
	"net/http"
	"runtime"
	"runtime/metrics"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/whitebyte0/martian/v3/martiantest"
	"github.com/whitebyte0/martian/v3/rawhttp"
)

// The tests of this file measure: what they found is in their log, and is
// to be read with -v. They fail only where memory must not depend on the
// size of a message.

// memoryUse tells what a piece of code did to the heap.
type memoryUse struct {
	peak      uint64 // the most that was in use above what was before, in bytes
	allocated uint64 // allocated in all, in bytes
}

// measure runs fn and watches the heap while it runs. The origin and the
// client of the test hold nothing that depends on the size of a message.
func measure(fn func()) memoryUse {
	runtime.GC()
	var before runtime.MemStats
	runtime.ReadMemStats(&before)

	var peak atomic.Int64
	stop, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case <-stop:
				return
			default:
			}
			var ms runtime.MemStats
			runtime.ReadMemStats(&ms)
			if d := int64(ms.HeapAlloc) - int64(before.HeapAlloc); d > peak.Load() {
				peak.Store(d)
			}
			time.Sleep(time.Millisecond)
		}
	}()

	fn()
	close(stop)
	<-done

	var after runtime.MemStats
	runtime.ReadMemStats(&after)
	return memoryUse{peak: uint64(peak.Load()), allocated: after.TotalAlloc - before.TotalAlloc}
}

func report(t *testing.T, use memoryUse, size int) {
	t.Helper()
	t.Logf("heap at the most %.1f MiB = %.1f x the body; allocated in all %.1f x the body",
		float64(use.peak)/(1<<20), float64(use.peak)/float64(size), float64(use.allocated)/float64(size))
}

// writeBody writes size bytes of body to w.
func writeBody(w io.Writer, size int) {
	buf := bytes.Repeat([]byte("x"), 64<<10)
	for size > 0 {
		n := min(size, len(buf))
		if _, err := w.Write(buf[:n]); err != nil {
			return
		}
		size -= n
	}
}

// draining is an origin that reads requests of length bytes, a piece at a
// time so that it holds nothing, and answers each with response.
func draining(length int, response string, done chan<- struct{}) func(net.Conn) {
	return func(conn net.Conn) {
		buf := make([]byte, 64<<10)
		for length > 0 {
			n, err := io.ReadFull(conn, buf[:min(length, len(buf))])
			if err != nil {
				return
			}
			length -= n
		}
		done <- struct{}{}
		io.WriteString(conn, response)
	}
}

// How much memory a body costs depends on who reads it. These are the
// arrangements snake-xx's handler makes. The body is measured at 1 MiB, which
// fits what is made room for in advance, and at 32 MiB, which does not.
func TestRawAnalysisMemoryOfABody(t *testing.T) {
	read := func(tm *martiantest.Modifier) {
		tm.ResponseFunc(func(res *http.Response) { io.ReadAll(res.Body) })
	}
	putBackResponse := func(tm *martiantest.Modifier) {
		tm.ResponseFunc(func(res *http.Response) {
			b, _ := io.ReadAll(res.Body)
			res.Body = io.NopCloser(bytes.NewReader(b))
		})
	}
	putBack := func(tm *martiantest.Modifier) {
		tm.RequestFunc(func(req *http.Request) {
			b, _ := io.ReadAll(req.Body)
			req.Body = io.NopCloser(bytes.NewReader(b))
		})
	}
	putBackSeekable := func(tm *martiantest.Modifier) {
		tm.RequestFunc(func(req *http.Request) {
			b, _ := io.ReadAll(req.Body)
			r := bytes.NewReader(b)
			req.Body = seekable{r, r}
		})
	}
	noop := func(*martiantest.Modifier) {}

	cases := []struct {
		name string
		mod  func(*martiantest.Modifier) // nil when nobody reads the body
		tap  bool
		// streamed tells that nothing held may depend on the size of the
		// body: it is passed on as it comes.
		streamed bool
	}{
		{"a response nobody reads", nil, false, true},
		{"a response a modifier reads", read, false, false},
		{"a response a modifier reads and puts back", putBackResponse, false, false},
		{"a request nobody reads", nil, false, true},
		{"a request nobody reads, with a tap", nil, true, false},
		{"a request a modifier reads and puts back", putBack, false, false},
		{"a request a modifier reads and puts back, with a tap", putBack, true, false},
		{"a request a modifier reads and puts back seekable", putBackSeekable, false, false},
		{"a request a modifier that does not read it", noop, false, true},
	}
	for _, size := range []int{1 << 20, 32 << 20} {
		for _, tc := range cases {
			isResponse := strings.HasPrefix(tc.name, "a response")
			t.Run(fmt.Sprintf("%d MiB/%s", size>>20, tc.name), func(t *testing.T) {
				p, addr := rawProxy(t)
				if tc.mod != nil {
					tm := martiantest.NewModifier()
					tc.mod(tm)
					p.SetRequestModifier(tm)
					p.SetResponseModifier(tm)
				}
				if tc.tap {
					p.RawTap = func(req *http.Request, wire []byte, complete bool) {}
				}
				conn := dialProxy(t, addr)

				var use memoryUse
				if isResponse {
					o := origin(t, func(conn net.Conn) {
						if _, err := http.ReadRequest(bufio.NewReader(conn)); err != nil {
							return
						}
						fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: %d\r\n\r\n", size)
						writeBody(conn, size)
					})
					use = measure(func() {
						write(t, conn, toProxy("GET / HTTP/1.1\r\nHost: "+o+"\r\n\r\n", o))
						readHead(t, conn)
						if n, err := io.CopyN(io.Discard, conn, int64(size)); err != nil || n != int64(size) {
							t.Errorf("the client received %d of %d bytes: %v", n, size, err)
						}
					})
				} else {
					done := make(chan struct{}, 1)
					o, setHandler := pendingOrigin(t)
					head := fmt.Sprintf("POST /upload HTTP/1.1\r\nHost: %s\r\nContent-Length: %d\r\n\r\n", o, size)
					setHandler(draining(len(head)+size, response0, done))
					use = measure(func() {
						write(t, conn, toProxy(head, o))
						writeBody(conn, size)
						select {
						case <-done:
						case <-time.After(rawTestTimeout):
							t.Fatal("the origin did not receive the request")
						}
						readFull(t, conn, len(response0))
					})
				}
				report(t, use, size)
				if tc.streamed && use.peak >= 4<<20 {
					t.Errorf("a body that is passed on as it comes took %.1f MiB of heap", float64(use.peak)/(1<<20))
				}
			})
		}
	}
}

const response0 = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"

// A tap is told of a request with its bytes, which are kept as they are
// written. What is kept of a streamed upload is bounded by RawTapLimit.
func TestRawAnalysisMemoryOfATappedUpload(t *testing.T) {
	for _, tc := range []struct {
		name  string
		limit int64
	}{
		{"the default limit, 32 MiB", 0},
		{"the limit snake-xx sets, 1 GiB", 1 << 30},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const size = 96 << 20
			done := make(chan struct{}, 1)
			o, setHandler := pendingOrigin(t)
			head := fmt.Sprintf("POST /upload HTTP/1.1\r\nHost: %s\r\nContent-Length: %d\r\n\r\n", o, size)
			setHandler(draining(len(head)+size, response0, done))

			p, addr := rawProxy(t)
			p.RawTapLimit = tc.limit
			p.RawTap = func(req *http.Request, wire []byte, complete bool) {}
			conn := dialProxy(t, addr)
			use := measure(func() {
				write(t, conn, toProxy(head, o))
				writeBody(conn, size)
				select {
				case <-done:
				case <-time.After(rawTestTimeout):
					t.Fatal("the origin did not receive the request")
				}
				readFull(t, conn, len(response0))
			})
			report(t, use, size)
		})
	}
}

// A chunk-size line that never ends: nothing of the body can be passed on
// until the line does. How much of it the proxy holds is up to whoever
// sends it.
func TestRawAnalysisMemoryOfAChunkLineThatNeverEnds(t *testing.T) {
	const sent = 64 << 20
	hold := make(chan struct{})
	o, setHandler := pendingOrigin(t)
	setHandler(func(conn net.Conn) {
		if _, err := http.ReadRequest(bufio.NewReader(conn)); err != nil {
			return
		}
		<-hold
	})
	_, addr := rawProxy(t)
	conn := dialProxy(t, addr)
	use := measure(func() {
		write(t, conn, toProxy("POST /upload HTTP/1.1\r\nHost: "+o+"\r\nTransfer-Encoding: chunked\r\n\r\n", o))
		writeBody(conn, sent) // no end of line
	})
	report(t, use, sent)
	close(hold)
	if use.peak >= 1<<20 {
		t.Errorf("the proxy holds %.1f MiB of a chunk-size line %d MiB long, with no end in sight",
			float64(use.peak)/(1<<20), sent>>20)
	}
}

// What an idle session costs: a client connection that did a request and
// stays open, with its connection to the origin.
func TestRawAnalysisMemoryOfIdleSessions(t *testing.T) {
	const n = 200
	const response = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"
	o, setHandler := pendingOrigin(t)
	request := "GET / HTTP/1.1\r\nHost: " + o + "\r\n\r\n"
	setHandler(canned(t, len(request), response, make(chan []byte, n)))
	_, addr := rawProxy(t)

	runtime.GC()
	var before runtime.MemStats
	runtime.ReadMemStats(&before)
	goroutines := rawGoroutines()

	var conns []net.Conn
	for i := 0; i < n; i++ {
		conn, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatalf("net.Dial(): %v", err)
		}
		conns = append(conns, conn)
		if _, err := io.WriteString(conn, toProxy(request, o)); err != nil {
			t.Fatalf("write: %v", err)
		}
		if _, err := io.ReadFull(conn, []byte(response)); err != nil {
			t.Fatalf("read: %v", err)
		}
	}
	time.Sleep(300 * time.Millisecond)
	runtime.GC()
	var after runtime.MemStats
	runtime.ReadMemStats(&after)
	t.Logf("%d idle sessions, each with its origin connection: %.1f KiB of heap and %.2f goroutines per session",
		n, float64(int64(after.HeapAlloc)-int64(before.HeapAlloc))/n/1024, float64(rawGoroutines()-goroutines)/n)

	// How often they wake the scheduler: a session that has an origin
	// connection waits for the client in short stretches.
	scheduled := func() uint64 {
		samples := []metrics.Sample{{Name: "/sched/latencies:seconds"}}
		metrics.Read(samples)
		var n uint64
		for _, c := range samples[0].Value.Float64Histogram().Counts {
			n += c
		}
		return n
	}
	rate := func() float64 {
		from := scheduled()
		time.Sleep(2 * time.Second)
		return float64(scheduled()-from) / 2
	}
	with := rate()
	for _, c := range conns {
		c.Close()
	}
	time.Sleep(200 * time.Millisecond)
	without := rate()
	t.Logf("goroutine runs per second: %.0f with the %d sessions, %.0f without; %.1f per idle session",
		with, n, without, (with-without)/n)
}

// What one request costs: a 64 KiB upload on a connection that stays open.
// read tells that a modifier reads the body and puts it back; raw that the
// proxy forwards bytes as they were sent, as it does without RawHTTP not.
// staleCheck is the proxy's RawStaleCheck.
func benchmarkExchange(b *testing.B, raw, read bool, staleCheck time.Duration) {
	const response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
	const body = 64 << 10

	ol, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		b.Fatalf("net.Listen(): %v", err)
	}
	defer ol.Close()
	request := "POST /upload HTTP/1.1\r\nHost: " + ol.Addr().String() +
		"\r\nUser-Agent: Mozilla/5.0\r\nAccept: */*\r\nAccept-Language: en\r\nAccept-Encoding: gzip, deflate\r\n" +
		"Content-Type: application/octet-stream\r\nX-Requested-With: XMLHttpRequest\r\n" +
		fmt.Sprintf("Content-Length: %d\r\n\r\n", body) + strings.Repeat("x", body)
	go func() {
		for {
			conn, err := ol.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				br := bufio.NewReader(conn)
				for {
					req, err := http.ReadRequest(br)
					if err != nil {
						return
					}
					io.Copy(io.Discard, req.Body)
					if _, err := io.WriteString(conn, response); err != nil {
						return
					}
				}
			}()
		}
	}()

	pl, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		b.Fatalf("net.Listen(): %v", err)
	}
	p := NewProxy()
	p.RawHTTP = raw
	p.RawStaleCheck = staleCheck
	p.RawCloseDelay = 200 * time.Millisecond
	if read {
		tm := martiantest.NewModifier()
		tm.RequestFunc(func(req *http.Request) {
			b, _ := io.ReadAll(req.Body)
			req.Body = io.NopCloser(bytes.NewReader(b))
		})
		p.SetRequestModifier(tm)
	}
	go p.Serve(pl)
	defer pl.Close()

	conn, err := net.Dial("tcp", pl.Addr().String())
	if err != nil {
		b.Fatalf("net.Dial(): %v", err)
	}
	defer conn.Close()
	res := make([]byte, len(response))

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := io.WriteString(conn, toProxy(request, ol.Addr().String())); err != nil {
			b.Fatalf("write: %v", err)
		}
		if _, err := io.ReadFull(conn, res); err != nil {
			b.Fatalf("read: %v", err)
		}
	}
	b.StopTimer()
}

// A 64 KiB upload on a connection that stays open, as it is read.
func BenchmarkRawExchange(b *testing.B) { benchmarkExchange(b, true, false, 0) }

// The same, with a modifier that reads the body and puts it back.
func BenchmarkRawExchangeBodyRead(b *testing.B) { benchmarkExchange(b, true, true, 0) }

// The same without RawHTTP, for comparison.
func BenchmarkLegacyExchange(b *testing.B) { benchmarkExchange(b, false, false, 0) }

// The first, with the look for a stale response on, as snake-xx has it: what
// the look costs on a connection that is used again.
func BenchmarkRawExchangeStaleCheck(b *testing.B) {
	benchmarkExchange(b, true, false, 250*time.Microsecond)
}

// The head of a request as the engine makes it into a message and back into
// bytes, with nothing changed.
func BenchmarkRawHead(b *testing.B) {
	const request = "POST /path?q=1 HTTP/1.1\r\nHost: example.test\r\nUser-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64)\r\n" +
		"Accept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8\r\nAccept-Language: en-US,en;q=0.9\r\n" +
		"Accept-Encoding: gzip, deflate, br\r\nContent-Type: application/json\r\nX-Requested-With: XMLHttpRequest\r\n" +
		"Cookie: session=0123456789abcdef0123456789abcdef; theme=dark\r\nX-Trace-Id: 0123456789abcdef0123456789abcdef\r\n\r\n"
	b.ReportAllocs()
	kept := 0
	for i := 0; i < b.N; i++ {
		br := bufio.NewReader(strings.NewReader(request))
		line, term, _ := rawhttp.Line(br)
		h, _ := rawhttp.ReadHead(br, line, term, 1<<20)
		rl, _ := rawhttp.ParseRequestLine(line)
		major, minor, _ := http.ParseHTTPVersion(rl.Proto)
		frame := rawhttp.RequestFrame(h, major, minor)
		hdr := h.Header()
		req := &http.Request{Method: rl.Method, Header: hdr, Host: hdr.Get("Host"), Proto: rl.Proto, ProtoMajor: major, ProtoMinor: minor}
		switch frame.Kind {
		case rawhttp.FramingLength:
			req.ContentLength = frame.Length
		}
		delete(hdr, "Host")
		base := rawhttp.SnapshotRequest(req)
		out, _ := rawhttp.ResolveRequest(h, base, req)
		kept += len(out)
	}
	_ = kept
}
