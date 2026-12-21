/*
Copyright © The ESO Authors

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    https://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package main

import (
	"strings"
	"time"

	// The sandbox has no file system to read time zones from.
	_ "time/tzdata"
)

// setLocal sets time.Local to the zone that TZ names, so now and date render in
// the controller's time zone: Go on wasip1 leaves time.Local as UTC. The host
// passes its own TZ to the guest (sandbox.go). As in Go on Linux, an empty TZ
// or one that names no known zone means UTC. A TZ that is a path to a zone
// file uses the zone name after "zoneinfo/".
func setLocal(tz string, set bool) {
	if !set {
		return
	}
	name := strings.TrimPrefix(tz, ":")
	if _, after, found := strings.Cut(name, "zoneinfo/"); found {
		name = after
	}
	loc, err := time.LoadLocation(name)
	if err != nil {
		loc = time.UTC
	}
	time.Local = loc
}
