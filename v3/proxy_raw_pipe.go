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
	"io"
	"net"
	"net/http"
	"net/url"
	"time"

	"github.com/whitebyte0/martian/v3/log"
	"github.com/whitebyte0/martian/v3/rawhttp"
)

// pipeHead sends the head of a request whose first line is not a request line
// as it is, to where that line says the request goes. Nothing of the
// connection is parsed after it: the rest is passed on untouched. handled
// tells that the line was taken, with the error that stopped it if any.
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
	host, scheme := s.pipeAuthority(line, h)
	hostname, port := splitHostPort(host)
	if host == "" || hostname == "" {
		// Nothing says where the request goes. It is answered like a request
		// whose line could be parsed and named no URL.
		if werr := s.writeResponse(s.noURLResponse(), true); werr != nil {
			log.Errorf("martian: failed to answer a request whose line names no URL: %v", werr)
		}
		return true, errRawNoURL
	}
	if port == "" {
		port = defaultPort(scheme)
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

// pipeAuthority says where a request goes whose first line is not a request
// line, and by what scheme: to the authority its target names when the line
// has one. The line ended by LF alone, but a server may end it at a bare CR:
// what follows the CR on the line is fields of the head then, before the lines
// that follow. A request that comes to the proxy directly goes where its line
// says and nowhere else. Inside a tunnel the line has a path for a target, and
// the request goes to the first Host field of its head, those after the bare CR
// included.
func (s *rawSession) pipeAuthority(line []byte, h *rawhttp.Head) (host, scheme string) {
	scheme = "http"
	if s.tls != nil {
		scheme = "https"
	}
	parts := bytes.Split(line, []byte("\r"))
	if u := targetAuthority(parts[0]); u != nil {
		host = u.Host
		if u.Scheme == "https" || u.Scheme == "http" && (s.tls == nil || s.p.AllowHTTP) {
			scheme = u.Scheme
		}
		return host, scheme
	}
	if !s.tunnel {
		return "", scheme
	}
	if len(parts) > 1 {
		crlf := []byte("\r\n")
		var glued bytes.Buffer
		for _, field := range parts[1:] {
			glued.Write(field)
			glued.Write(crlf)
		}
		if gh, _ := rawhttp.ReadHead(bufio.NewReader(&glued), parts[0], crlf, rawMaxHead); gh != nil {
			if host = hostAuthority(gh.Header().Get("Host")); host != "" {
				return host, scheme
			}
		}
	}
	return hostAuthority(h.Header().Get("Host")), scheme
}

// targetAuthority is the authority the target of a request line names, when
// the target is absolute. The line is one ParseRequestLine rejects: when its
// words read as method, target and version, the middle one is the target.
func targetAuthority(line []byte) *url.URL {
	target := ""
	if rl, ok := rawhttp.ParseRequestLine(line); ok {
		target = rl.Target
	} else if w := bytes.Fields(line); len(w) == 3 {
		target = string(w[1])
	} else {
		return nil
	}
	u := parseTarget(target)
	if u.Scheme == "" || u.Host == "" {
		return nil
	}
	return u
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
