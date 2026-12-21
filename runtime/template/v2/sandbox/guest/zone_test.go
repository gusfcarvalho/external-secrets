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
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestSetLocal(t *testing.T) {
	previous := time.Local
	t.Cleanup(func() { time.Local = previous })

	for _, tc := range []struct {
		tz   string
		want string
	}{
		{"Asia/Tokyo", "Asia/Tokyo"},
		{":Europe/Berlin", "Europe/Berlin"},
		{"/usr/share/zoneinfo/America/Sao_Paulo", "America/Sao_Paulo"},
		{"", "UTC"},
		{"Not/AZone", "UTC"},
	} {
		time.Local = previous
		setLocal(tc.tz, true)
		require.Equal(t, tc.want, time.Local.String(), "TZ=%q", tc.tz)
	}

	// No TZ leaves time.Local as the platform set it: UTC on wasip1.
	time.Local = time.UTC
	setLocal("Asia/Tokyo", false)
	require.Equal(t, time.UTC, time.Local)
}
