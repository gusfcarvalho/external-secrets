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

package sandbox

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/tetratelabs/wazero/sys"

	"github.com/external-secrets/external-secrets/runtime/template/v2/render"
	"github.com/external-secrets/external-secrets/runtime/template/v2/sandbox/internal/protocol"
	"github.com/external-secrets/external-secrets/runtime/template/v2/sprig"
)

// testLimits keep the time-bound cases fast, with the default memory.
var testLimits = Limits{Timeout: 2 * time.Second, MemoryMiB: defaultMemoryMiB}

// newTestEngine runs the test guest: the real function map plus deliberately
// badly written functions (guest/extra_testguest.go) that stand in for any
// function added later.
func newTestEngine(t *testing.T, lim Limits) *engine {
	t.Helper()
	requireGuestTests(t)
	e := &engine{
		load: func() ([]byte, error) {
			b, err := os.ReadFile("testdata/guest-test.wasm")
			if err != nil {
				t.Fatalf("test guest not built (run make generate): %v", err)
			}
			return b, nil
		},
		limits: func() Limits { return lim },
	}
	t.Cleanup(e.close)
	return e
}

// requireGuestTests skips tests that run the guest unless ESO_SANDBOX_TESTS is
// set. Compiling the guest takes about 36 s and 1.7 GiB under -race, so make
// test leaves them to make test.sandbox, which CI runs when the template code
// changes (.github/workflows/template-sandbox.yml).
func requireGuestTests(t *testing.T) {
	t.Helper()
	if os.Getenv("ESO_SANDBOX_TESTS") == "" {
		t.Skip("runs the template sandbox guest: set ESO_SANDBOX_TESTS=1 or run make test.sandbox")
	}
}

var (
	sharedOnce   sync.Once
	sharedEngine *engine
)

func testEngine(t *testing.T) *engine {
	t.Helper()
	requireGuestTests(t)
	sharedOnce.Do(func() {
		// Not newTestEngine: tests share this engine, so no test closes it.
		sharedEngine = &engine{
			load:   func() ([]byte, error) { return os.ReadFile("testdata/guest-test.wasm") },
			limits: func() Limits { return testLimits },
		}
	})
	return sharedEngine
}

func renderOne(e *engine, source string, data map[string][]byte) ([]byte, error) {
	if data == nil {
		data = map[string][]byte{}
	}
	out, err := e.newRenderer().Render(render.Batch{
		Data:      []render.Data{{Flat: data}},
		Templates: []render.Template{{Name: "t", Source: []byte(source), MissingKeyError: true}},
	})
	if err != nil {
		return nil, err
	}
	return out[0], nil
}

func kib(n int, c string) []byte { return []byte(strings.Repeat(c, n<<10)) }

func TestRender(t *testing.T) {
	e := testEngine(t)
	r := e.newRenderer()

	binary := []byte{0xff, 0x00, 0xfe, 'a'}
	out, err := r.Render(render.Batch{
		LeftDelim:  "<<",
		RightDelim: ">>",
		Data: []render.Data{
			{Flat: map[string][]byte{"bin": binary, "name": []byte("eso")}},
			{Nested: map[string]map[string][]byte{"auth": {"token": []byte("t0k")}}},
		},
		Templates: []render.Template{
			{Name: "binary", Source: []byte("<< .bin >>"), MissingKeyError: true},
			{Name: "upper", Source: []byte("<< .name | upper >>"), MissingKeyError: true},
			{Name: "nested", Source: []byte("<< .auth.token >>"), Data: 1},
			{Name: "missing", Source: []byte("<< .nope >>")},
		},
	})
	require.NoError(t, err)
	require.Equal(t, [][]byte{binary, []byte("ESO"), []byte("t0k"), []byte("<no value>")}, out)
}

func TestRenderStopsAtFirstFailure(t *testing.T) {
	e := testEngine(t)
	for _, tc := range []struct {
		name   string
		source string
		phase  render.Phase
	}{
		{"parse", "{{ .a ", render.PhaseParse},
		{"execute", "{{ .missing }}", render.PhaseExecute},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, err := e.newRenderer().Render(render.Batch{
				Data: []render.Data{{Flat: map[string][]byte{"a": []byte("1")}}},
				Templates: []render.Template{
					{Name: "first", Source: []byte("{{ .a }}"), MissingKeyError: true},
					{Name: "second", Source: []byte(tc.source), MissingKeyError: true},
					{Name: "third", Source: []byte("{{ .a }}"), MissingKeyError: true},
				},
			})
			var te *render.TemplateError
			require.ErrorAs(t, err, &te)
			require.Equal(t, 1, te.Index)
			require.Equal(t, tc.phase, te.Phase)
			require.Contains(t, te.Message, "second")
			require.Equal(t, [][]byte{[]byte("1")}, out)
		})
	}
}

func TestRenderRejectsInvalidBatch(t *testing.T) {
	_, err := testEngine(t).newRenderer().Render(render.Batch{Templates: []render.Template{{Name: "t", Data: 3}}})
	require.ErrorContains(t, err, "refers to data set 3")
}

// TestAttacksAreContained renders templates that exhaust memory or time, and
// functions written without any limit. Each must fail on its own and leave the
// sandbox able to render.
func TestAttacksAreContained(t *testing.T) {
	e := testEngine(t)
	cm := map[string][]byte{"cm": kib(900, "c")}
	const (
		memory  = "memory limit"
		timeout = "time budget"
	)
	for _, tc := range []struct {
		name   string
		source string
		data   map[string][]byte
		want   []string // one of these; empty means the render must succeed
	}{
		// Template patterns.
		// Unbounded in memory and time: whichever limit it reaches first.
		{"self-referencing dict", `{{ $d := dict }}{{ $_ := set $d "a" $d }}{{ $d }}`, nil, []string{memory, "aborted", timeout}},
		{"cat doubling", `{{ $b := "x" }}{{ range until 40 }}{{ $b = cat $b $b }}{{ end }}{{ len $b }}`, nil, []string{memory}},
		{"printf doubling", `{{ $b := "x" }}{{ range until 40 }}{{ $b = printf "%s%s" $b $b }}{{ end }}{{ len $b }}`, nil, []string{memory}},
		{"shared list doubling then print", `{{ $l := list "xxxxxxxx" }}{{ range until 40 }}{{ $l = list $l $l }}{{ end }}{{ $l }}`, nil, []string{memory, timeout}},
		{"nested ranges", `{{ $l := until 10000 }}{{ range $l }}{{ range $l }}{{ end }}{{ end }}`, nil, []string{timeout}},
		{"range over int", `{{ range 1000000000000 }}{{ end }}`, nil, []string{timeout}},
		{"exponential define", `{{ define "a" }}{{ if lt (len .) 40 }}{{ template "a" (print . "x") }}{{ template "a" (print . "x") }}{{ end }}{{ end }}{{ template "a" "" }}`, nil, []string{timeout}},
		{"large ConfigMap echoed twice", `{{ .cm }}{{ .cm }}`, cm, []string{"template output exceeds"}},
		{"large ConfigMap plus 150 KiB literal", `{{ .cm }}` + string(kib(150, "L")), cm, []string{"template output exceeds"}},
		{"large ConfigMap plus 100 KiB literal", `{{ .cm }}` + string(kib(100, "L")), cm, nil},
		{"large ConfigMap through b64enc twice", `{{ .cm | b64enc | b64enc | len }}`, cm, nil},
		// Functions written without limits.
		{"unsafeCat doubling", `{{ $b := "x" }}{{ range until 40 }}{{ $b = unsafeCat $b $b }}{{ end }}{{ len $b }}`, nil, []string{memory}},
		{"unsafeRepeat 1<<40", `{{ unsafeRepeat 1099511627776 "x" | len }}`, nil, []string{"unsafeRepeat", memory}},
		{"unsafeSpin", `{{ unsafeSpin }}`, nil, []string{timeout}},
		{"unsafeRecurse", `{{ unsafeRecurse }}`, nil, []string{memory, "aborted"}},
		{"unsafePanic", `{{ unsafePanic }}`, nil, []string{"boom"}},
		{"unsafeStdout", `{{ unsafeStdout 64 }}`, nil, []string{"more output than allowed"}},
		{"unsafeExit0", `{{ unsafeExit0 }}`, nil, []string{protocol.ErrInvalidFrame.Error()}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := renderOne(e, tc.source, tc.data)
			if len(tc.want) == 0 {
				require.NoError(t, err)
			} else {
				require.Error(t, err)
				matched := false
				for _, w := range tc.want {
					matched = matched || strings.Contains(err.Error(), w)
				}
				require.Truef(t, matched, "error %q contains none of %q", err, tc.want)
			}
			out, err := renderOne(e, "{{ .a | upper }}", map[string][]byte{"a": []byte("still rendering")})
			require.NoError(t, err)
			require.Equal(t, "STILL RENDERING", string(out))
		})
	}
}

func TestLeakedGoroutineDiesWithTheInstance(t *testing.T) {
	e := testEngine(t)
	// Whether the goroutine reaches the memory limit before the render ends
	// is a race; either way it must not outlive the instance.
	_, _ = renderOne(e, `{{ unsafeLeak }}`, nil)
	out, err := renderOne(e, `ok`, nil)
	require.NoError(t, err)
	require.Equal(t, "ok", string(out))
}

func TestGuestCannotBlockTheHost(t *testing.T) {
	// A real nanosleep blocks in the host, where the deadline cannot stop it:
	// the prototype held a render 20 s past a 3 s deadline. Without one, the
	// guest's sleep waits inside the guest and ends at the deadline.
	start := time.Now()
	_, err := renderOne(testEngine(t), `{{ unsafeSleep 30 }}`, nil)
	require.ErrorContains(t, err, "time budget")
	require.Less(t, time.Since(start), testLimits.Timeout+time.Second)
}

func TestTimeBudgetSpansTheRenderer(t *testing.T) {
	e := newTestEngine(t, Limits{Timeout: time.Second, MemoryMiB: defaultMemoryMiB})
	r := e.newRenderer()
	batch := func(src string) render.Batch {
		return render.Batch{Data: []render.Data{{Flat: map[string][]byte{}}}, Templates: []render.Template{{Name: "t", Source: []byte(src)}}}
	}
	_, err := r.Render(batch(`{{ unsafeSpin }}`))
	require.ErrorContains(t, err, "time budget of 1s")

	// The object's budget is spent: its next template fails without running.
	start := time.Now()
	_, err = r.Render(batch(`ok`))
	require.ErrorContains(t, err, "time budget of 1s")
	require.Less(t, time.Since(start), 100*time.Millisecond)

	// Another object has a budget of its own.
	out, err := e.newRenderer().Render(batch(`ok`))
	require.NoError(t, err)
	require.Equal(t, "ok", string(out[0]))
}

func TestConcurrencyLimitDoesNotChargeWaiting(t *testing.T) {
	e := newTestEngine(t, Limits{Timeout: time.Second, MemoryMiB: defaultMemoryMiB, MaxConcurrent: 1})
	_, _ = renderOne(e, "warm up", nil)
	start := time.Now()
	var wg sync.WaitGroup
	errs := make([]error, 2)
	for i := range errs {
		wg.Go(func() { _, errs[i] = renderOne(e, `{{ unsafeSpin }}`, nil) })
	}
	wg.Wait()
	// One slot: the renders run one after the other, and the second still
	// gets its full budget after waiting for the first.
	require.GreaterOrEqual(t, time.Since(start), 2*time.Second)
	for _, err := range errs {
		require.ErrorContains(t, err, "time budget")
	}
}

func TestMaxConcurrentRenders(t *testing.T) {
	// One render at a time unless --template-max-concurrent-renders says otherwise.
	require.Equal(t, 1, defaultEngine.limits().MaxConcurrent)

	// At least one render runs.
	e := newTestEngine(t, Limits{Timeout: time.Second, MemoryMiB: defaultMemoryMiB, MaxConcurrent: 0})
	require.NoError(t, e.init())
	require.Equal(t, 1, cap(e.sem))
}

// TestDefaultMemoryCoversCommonTemplates renders, at the default memory, the
// heaviest of the measured common templates; defaultMemoryMiB documents them.
func TestDefaultMemoryCoversCommonTemplates(t *testing.T) {
	// A long timeout: this measures memory, and parsing is slow under -race.
	e := newTestEngine(t, Limits{Timeout: time.Minute, MemoryMiB: defaultMemoryMiB})
	for _, tc := range []struct {
		name   string
		source string
		data   map[string][]byte
	}{
		{"derivePassword", `{{ derivePassword 1 "long" "password" "user" "example.com" | len }}`, nil},
		{"100 KiB through fromYaml", `{{ .y | fromYaml | toYaml | len }}`, map[string][]byte{"y": yamlOf(100 << 10)}},
		{"1 MiB through fromJson", `{{ .j | fromJson | toJson | len }}`, map[string][]byte{"j": jsonOf(1 << 20)}},
		{"1 MiB echoed", `{{ .a | len }}`, map[string][]byte{"a": kib(1024, "a")}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := renderOne(e, tc.source, tc.data)
			require.NoError(t, err)
		})
	}
}

func TestMemoryIsTheConfiguredAllocation(t *testing.T) {
	// The minimum is enforced: the guest needs room to start.
	e := newTestEngine(t, Limits{Timeout: time.Minute, MemoryMiB: 1})
	require.NoError(t, e.init())
	require.Equal(t, minMemoryMiB, e.lim.MemoryMiB)
	// And the maximum: a 32-bit WebAssembly memory addresses 4 GiB.
	huge := newTestEngine(t, Limits{Timeout: time.Minute, MemoryMiB: 1 << 20})
	require.NoError(t, huge.init())
	require.Equal(t, maxMemoryMiB, huge.lim.MemoryMiB)

	// Small inputs render in the minimum, and the error names the flag when
	// a template needs more.
	out, err := renderOne(e, `{{ .a | upper }}`, map[string][]byte{"a": []byte("small")})
	require.NoError(t, err)
	require.Equal(t, "SMALL", string(out))
	// derivePassword's 32 MiB of scrypt is on the host.
	out, err = renderOne(e, `{{ derivePassword 1 "long" "password" "user" "example.com" }}`, nil)
	require.NoError(t, err)
	require.Equal(t, "ZedaFaxcZaso9*", string(out))

	// The allocation does not grow with the input: 1 MiB of JSON, which
	// renders at the default, needs 29 MiB to parse.
	_, err = renderOne(e, `{{ .j | fromJson | toJson | len }}`, map[string][]byte{"j": jsonOf(1 << 20)})
	require.ErrorContains(t, err, "memory limit of 16 MiB (--template-render-memory)")
	require.ErrorContains(t, err, "memory limit of 16 MiB (--template-render-memory)")
}

// jsonOf returns a JSON object of about n bytes, shaped like provider data.
func jsonOf(n int) []byte {
	var b strings.Builder
	b.WriteString("{")
	for i := 0; b.Len() < n; i++ {
		if i > 0 {
			b.WriteString(",")
		}
		fmt.Fprintf(&b, `"key%07d":{"name":"%s","n":%d,"list":[1,2,3]}`, i, strings.Repeat("v", 40), i)
	}
	b.WriteString("}")
	return []byte(b.String())
}

// yamlOf returns a YAML document of about n bytes, shaped like jsonOf.
func yamlOf(n int) []byte {
	var b strings.Builder
	for i := 0; b.Len() < n; i++ {
		fmt.Fprintf(&b, "key%07d:\n  name: %s\n  n: %d\n  list:\n  - 1\n  - 2\n  - 3\n", i, strings.Repeat("v", 40), i)
	}
	return []byte(b.String())
}

func TestKeyGenerationRunsOnTheHost(t *testing.T) {
	e := testEngine(t)
	start := time.Now()
	out, err := renderOne(e, `{{ genPrivateKey "rsa" }}`, nil)
	require.NoError(t, err)
	block, _ := pem.Decode(out)
	require.NotNil(t, block)
	key, err := x509.ParsePKCS1PrivateKey(block.Bytes)
	require.NoError(t, err)
	require.Equal(t, 4096, key.N.BitLen())

	out, err = renderOne(e, `{{ (genCA "eso" 1).Cert }}`, nil)
	require.NoError(t, err)
	block, _ = pem.Decode(out)
	require.NotNil(t, block)
	_, err = x509.ParseCertificate(block.Bytes)
	require.NoError(t, err)
	// In WebAssembly these took 11 s to over 30 s.
	require.Less(t, time.Since(start), testLimits.Timeout)

	// derivePassword's scrypt runs on the host, with the same results.
	for _, v := range []struct{ src, want string }{
		{`{{ derivePassword 1 "long" "password" "user" "example.com" }}`, "ZedaFaxcZaso9*"},
		{`{{ derivePassword 1 "maximum" "pässwörd" "" "ünïcode.example" }}`, "Q2%IkODoHS@5klnpQGlX"},
		{`{{ derivePassword 1 "pin" "" "user" "" }}`, "3319"},
	} {
		out, err := renderOne(e, v.src, nil)
		require.NoError(t, err)
		require.Equal(t, v.want, string(out))
	}
	out, err = renderOne(e, `{{ derivePassword 1 "long" (repeat 70000 "x") "user" "example.com" }}`, nil)
	require.NoError(t, err)
	require.Contains(t, string(out), "too long")
}

func TestHostKeyFunctionsValidateInput(t *testing.T) {
	require.Equal(t, int32(sprig.HostErrInvalidArgument), generateRSAKey(context.Background(), nil, 1024, 0, 1<<14))
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	require.Equal(t, int32(sprig.HostErrCanceled), generateRSAKey(canceled, nil, 4096, 0, 1<<14))
	require.Equal(t, int32(sprig.HostErrCanceled), generateDSAKey(canceled, nil, 0, 1<<14))
	require.Equal(t, int32(sprig.HostErrCanceled), deriveMasterKey(canceled, nil, 0, 0, 0, 0, 0))
	require.Equal(t, int32(sprig.HostErrInvalidArgument), deriveMasterKey(context.Background(), nil, 0, sprig.MaxMasterKeyInput+1, 0, 0, 0))
	require.Equal(t, int32(sprig.HostErrInvalidArgument), deriveMasterKey(context.Background(), nil, 0, 0, 0, sprig.MaxMasterKeyInput+1, 0))
}

func TestNotBuiltFailsClosed(t *testing.T) {
	e := &engine{load: func() ([]byte, error) { return nil, errors.New("missing") }, limits: func() Limits { return testLimits }}
	_, err := renderOne(e, "x", nil)
	require.ErrorIs(t, err, errNotBuilt)
}

func TestInitReportsAMissingGuest(t *testing.T) {
	previous := defaultEngine
	t.Cleanup(func() { defaultEngine = previous })
	defaultEngine = &engine{load: func() ([]byte, error) { return nil, nil }, limits: func() Limits { return testLimits }}
	require.ErrorIs(t, Init(), errNotBuilt)
}

// TestTemplatesUseTheControllersTimeZone checks that the guest renders times in
// the zone of the controller's TZ, and that it has the zone database that
// dateInZone needs.
func TestTemplatesUseTheControllersTimeZone(t *testing.T) {
	t.Setenv("TZ", "Asia/Tokyo")
	e := newTestEngine(t, testLimits)
	out, err := renderOne(e, `{{ now | date "-0700" }}`, nil)
	require.NoError(t, err)
	require.Equal(t, "+0900", string(out))
	// toDate parses in the local zone: 12:00 in Tokyo is 23:00 the day before
	// in New York.
	out, err = renderOne(e, `{{ dateInZone "02 15:04 MST" (toDate "2006-01-02 15:04" "2026-06-02 12:00") "America/New_York" }}`, nil)
	require.NoError(t, err)
	require.Equal(t, "01 23:00 EDT", string(out))

	// Without TZ the guest renders in UTC, as the controller's image does: it
	// has no /etc/localtime.
	require.NoError(t, os.Unsetenv("TZ"))
	e = newTestEngine(t, testLimits)
	out, err = renderOne(e, `{{ now | date "MST" }}`, nil)
	require.NoError(t, err)
	require.Equal(t, "UTC", string(out))
}

func TestOutcome(t *testing.T) {
	for _, tc := range []struct {
		name     string
		err      error
		deadline bool
		stderr   string
		want     string // empty: the guest finished
	}{
		{"finished", nil, false, "", ""},
		{"finished as the deadline passed", sys.NewExitError(0), true, "", ""},
		{"stopped by the deadline", sys.NewExitError(sys.ExitCodeDeadlineExceeded), false, "", context.DeadlineExceeded.Error()},
		{"failed as the deadline passed", sys.NewExitError(2), true, "", context.DeadlineExceeded.Error()},
		{"out of memory", sys.NewExitError(2), false, "fatal error: out of memory\n", errOutOfMemory.Error()},
		{"panic", sys.NewExitError(2), false, "goroutine 1\npanic: boom\n", "aborted: panic: boom"},
		{"no reason", sys.NewExitError(3), false, "", "aborted: exit code 3"},
		{"trap", errors.New("wasm error: unreachable\nstack"), false, "", "aborted: wasm error: unreachable"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := outcome(tc.err, tc.deadline, tc.stderr)
			if tc.want == "" {
				require.NoError(t, err)
				return
			}
			require.ErrorContains(t, err, tc.want)
		})
	}
}

func TestNonPositiveTimeoutUsesTheDefault(t *testing.T) {
	e := newTestEngine(t, Limits{Timeout: 0, MemoryMiB: defaultMemoryMiB})
	require.NoError(t, e.init())
	require.Equal(t, defaultTimeout, e.lim.Timeout)
}

func TestOutputIsCapped(t *testing.T) {
	w := &capWriter{max: 4}
	n, err := w.Write([]byte("abc"))
	require.NoError(t, err)
	require.Equal(t, 3, n)
	_, err = w.Write([]byte("de"))
	require.Error(t, err)
	require.True(t, w.exceeded)
	require.Equal(t, "abc", w.buf.String())
}
