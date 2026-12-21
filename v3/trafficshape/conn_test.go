// Copyright 2015 Google Inc. All rights reserved.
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

package trafficshape

import (
	"testing"
	"time"
)

// A shape is for the connections established after it was set. The clock may
// not move between the two: a connection established at the very time of the
// update is shaped, and one established before is not.
func TestCheckExistenceAndValidity(t *testing.T) {
	const regex = "http://example/example"
	updated := time.Now()
	shapes := &urlShapes{
		M:                map[string]*urlShape{regex: {}},
		LastModifiedTime: updated,
	}

	for _, test := range []struct {
		name        string
		established time.Time
		urlRegex    string
		want        bool
	}{
		{"established before the update", updated.Add(-time.Second), regex, false},
		{"established when the map was updated", updated, regex, true},
		{"established after the update", updated.Add(time.Second), regex, true},
		{"a url regex that is not in the map", updated.Add(time.Second), "http://example/other", false},
	} {
		conn := &Conn{Shapes: shapes, Established: test.established}

		if got := conn.CheckExistenceAndValidity(test.urlRegex); got != test.want {
			t.Errorf("%s: CheckExistenceAndValidity(%q): got %t, want %t", test.name, test.urlRegex, got, test.want)
		}
	}
}
