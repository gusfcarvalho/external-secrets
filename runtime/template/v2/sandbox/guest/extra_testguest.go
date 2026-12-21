//go:build esosandboxtest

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
	"os"
	"strings"
	tpl "text/template"
	"time"
)

// extraFuncs are deliberately badly written functions, compiled only into the
// test guest. They stand in for any function added later without limits: the
// sandbox must contain each of them without knowing what it does.
var extraFuncs = tpl.FuncMap{
	"unsafeCat":    func(a, b string) string { return a + b },
	"unsafeRepeat": func(n int, s string) string { return strings.Repeat(s, n) },
	// Loops forever inside one function call, out of reach of any template-level check.
	"unsafeSpin": func() int {
		x := 0
		for {
			x++
		}
	},
	"unsafeRecurse": func() int { return unsafeRecurse(0) },
	// Blocks in a host call.
	"unsafeSleep": func(seconds int) string {
		time.Sleep(time.Duration(seconds) * time.Second)
		return "woke"
	},
	// Writes straight to stdout, bypassing the bounded output buffer.
	"unsafeStdout": func(mib int) string {
		chunk := []byte(strings.Repeat("y", 1<<20))
		for range mib {
			_, _ = os.Stdout.Write(chunk)
		}
		return ""
	},
	// Keeps allocating in a goroutine after the function returns.
	"unsafeLeak": func() string {
		go func() {
			for {
				leaked = append(leaked, strings.Repeat("z", 1<<20))
			}
		}()
		time.Sleep(time.Millisecond)
		return "leaked"
	},
	"unsafePanic": func() string { panic("boom") },
	// Ends the process with status 0 before any result is written.
	"unsafeExit0": func() string {
		os.Exit(0)
		return ""
	},
}

var leaked []string

//go:noinline
func unsafeRecurse(n int) int {
	var pad [256]byte
	pad[n%256] = byte(n)
	return unsafeRecurse(n+1) + int(pad[0])
}
