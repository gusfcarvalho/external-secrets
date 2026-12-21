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

// Package sandbox renders templates in a WebAssembly sandbox (wazero), so a
// template cannot exhaust the controller's memory or CPU however it is written
// and whatever its functions do. Each batch runs in a fresh instance with a
// hard memory cap, inside a time budget shared by the whole object, with
// capped output and no host access beyond a clock, randomness and two
// fixed-cost key-generation functions.
//
// Importing this package links the sandbox into the binary and registers it
// with runtime/template/v2/render. Without it, templates are not rendered.
package sandbox

import (
	"bytes"
	"context"
	"crypto/rand"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/spf13/pflag"
	"github.com/tetratelabs/wazero"
	"github.com/tetratelabs/wazero/imports/wasi_snapshot_preview1"
	"github.com/tetratelabs/wazero/sys"

	"github.com/external-secrets/external-secrets/runtime/feature"
	"github.com/external-secrets/external-secrets/runtime/template/v2/render"
	"github.com/external-secrets/external-secrets/runtime/template/v2/sandbox/internal/protocol"
	"github.com/external-secrets/external-secrets/runtime/template/v2/sprig"
)

//go:generate env GOOS=wasip1 GOARCH=wasm go build -trimpath -ldflags "-s -w" -o wasm/guest.wasm ./guest
//go:generate env GOOS=wasip1 GOARCH=wasm go build -trimpath -ldflags "-s -w" -tags esosandboxtest -o testdata/guest-test.wasm ./guest

// wasm/ holds the guest module built by go generate (make generate). The
// committed README keeps the embed pattern valid before it is built.
//
//go:embed wasm
var wasmFS embed.FS

const guestPath = "wasm/guest.wasm"

var errNotBuilt = errors.New("template sandbox: the guest module is not built into this binary (run make generate)")

const (
	// defaultMemoryMiB is the memory of one render, sized for 100 KiB of YAML
	// through fromYaml (30 MiB). Other measured minimums: the guest's runtime
	// and data 9 MiB, 1 MiB echoed 17 MiB, 1 MiB of JSON through fromJson
	// 29 MiB. derivePassword's scrypt runs on the host (hostfuncs.go).
	defaultMemoryMiB = 32
	// minMemoryMiB leaves the guest room to start and to read a 1 MiB input.
	minMemoryMiB = 16
	// maxMemoryMiB is all a 32-bit WebAssembly memory can address.
	maxMemoryMiB = 4096
	// maxStderrBytes bounds what the guest can make the host keep from stderr.
	maxStderrBytes = 64 << 10
)

// Limits bound the sandbox. Timeout is per object (render.Renderer), not per
// template, so an object with many templates gets no more time than one.
// MemoryMiB is allocated to every render, whatever its input, and at most
// MaxConcurrent renders run at once, so the sandbox holds at most
// MaxConcurrent × MemoryMiB.
type Limits struct {
	Timeout       time.Duration
	MemoryMiB     int
	MaxConcurrent int
}

const defaultTimeout = 10 * time.Second

// flagLimits holds the flags. One render runs at a time by default: with the
// default --concurrent=1 a second slot renders no faster, and it would hold
// another render's memory.
var flagLimits = Limits{Timeout: defaultTimeout, MemoryMiB: defaultMemoryMiB, MaxConcurrent: 1}

var defaultEngine = &engine{
	load:   func() ([]byte, error) { return wasmFS.ReadFile(guestPath) },
	limits: func() Limits { return flagLimits },
}

func init() {
	fs := pflag.NewFlagSet("template-sandbox", pflag.ExitOnError)
	fs.DurationVar(&flagLimits.Timeout, "template-render-timeout", flagLimits.Timeout,
		"time budget for rendering all templates of one object in the template sandbox")
	fs.IntVar(&flagLimits.MemoryMiB, "template-render-memory", flagLimits.MemoryMiB,
		fmt.Sprintf("memory in MiB of one template render in the template sandbox (%d to %d)", minMemoryMiB, maxMemoryMiB))
	fs.IntVar(&flagLimits.MaxConcurrent, "template-max-concurrent-renders", flagLimits.MaxConcurrent,
		"how many template renders run at once in the template sandbox; the rest wait")
	feature.Register(feature.Feature{Flags: fs})
	render.Register(func() render.Renderer { return defaultEngine.newRenderer() })
}

// Init compiles the guest now, and reports a binary built without it. The
// controller calls it at startup, after its flags are parsed, so a missing
// guest stops the process instead of failing every object's templates, and the
// compile (about 2 s) happens before the first reconcile. Without Init, the
// guest is compiled at the first render.
func Init() error {
	return defaultEngine.init()
}

// engine compiles the guest once, into one wazero runtime whose memory limit
// is the render memory, and runs a fresh instance of it for every batch.
type engine struct {
	load   func() ([]byte, error)
	limits func() Limits

	once sync.Once
	err  error
	lim  Limits
	// tz is the controller's TZ, passed to the guest so templates render
	// times in the same zone as before the sandbox; tzSet is false if unset.
	tz       string
	tzSet    bool
	sem      chan struct{}
	rt       wazero.Runtime
	compiled wazero.CompiledModule
}

// compilationCache is shared by every runtime in the process, so the guest is
// compiled once (about 2 s) however many engines there are.
var compilationCache = wazero.NewCompilationCache()

func (e *engine) init() error {
	e.once.Do(func() {
		e.lim = e.limits()
		if e.lim.Timeout <= 0 {
			e.lim.Timeout = defaultTimeout
		}
		e.lim.MemoryMiB = min(max(e.lim.MemoryMiB, minMemoryMiB), maxMemoryMiB)
		e.lim.MaxConcurrent = max(e.lim.MaxConcurrent, 1)
		e.tz, e.tzSet = os.LookupEnv("TZ")
		e.sem = make(chan struct{}, e.lim.MaxConcurrent)
		module, err := e.load()
		if err != nil || len(module) == 0 {
			e.err = errNotBuilt
			return
		}
		e.err = e.compile(module)
	})
	return e.err
}

func (e *engine) compile(module []byte) error {
	ctx := context.Background()
	cfg := wazero.NewRuntimeConfig().
		WithCompilationCache(compilationCache).
		// Stop guest code when the render's context ends, even inside a loop.
		WithCloseOnContextDone(true).
		WithMemoryLimitPages(uint32(e.lim.MemoryMiB) * 16). //nolint:gosec // 64 KiB pages; MemoryMiB is clamped to maxMemoryMiB in init
		// Allocate the cap up front: growing on demand copies memory and made
		// host memory peak at 2 to 4 times the cap.
		WithMemoryCapacityFromMax(true)
	rt := wazero.NewRuntimeWithConfig(ctx, cfg)
	if _, err := wasi_snapshot_preview1.Instantiate(ctx, rt); err != nil {
		_ = rt.Close(ctx)
		return fmt.Errorf("template sandbox: %w", err)
	}
	if err := instantiateHostFunctions(ctx, rt); err != nil {
		_ = rt.Close(ctx)
		return fmt.Errorf("template sandbox: %w", err)
	}
	compiled, err := rt.CompileModule(ctx, module)
	if err != nil {
		_ = rt.Close(ctx)
		return fmt.Errorf("template sandbox: %w", err)
	}
	e.rt, e.compiled = rt, compiled
	return nil
}

// close releases the engine's runtime. The controller's engine lives as long
// as the process; tests close theirs.
func (e *engine) close() {
	if e.rt != nil {
		_ = e.rt.Close(context.Background())
	}
}

func (e *engine) newRenderer() render.Renderer {
	return &renderer{e: e}
}

// renderer renders the batches of one object within one time budget.
type renderer struct {
	e *engine
	// mu serializes the object's renders, so each one sees what the previous
	// ones left of the budget.
	mu      sync.Mutex
	started bool
	left    time.Duration
}

func (r *renderer) Render(batch render.Batch) ([][]byte, error) {
	if err := batch.Validate(); err != nil {
		return nil, err
	}
	if len(batch.Templates) == 0 {
		return [][]byte{}, nil
	}
	if err := r.e.init(); err != nil {
		return nil, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.started {
		r.started, r.left = true, r.e.lim.Timeout
	}
	if r.left <= 0 {
		return nil, r.timeoutError()
	}
	req, err := json.Marshal(batch)
	if err != nil {
		return nil, err
	}

	// Waiting for a slot does not use the object's budget.
	r.e.sem <- struct{}{}
	defer func() { <-r.e.sem }()

	ctx, cancel := context.WithTimeout(context.Background(), r.left)
	defer cancel()
	start := time.Now()
	resp, err := r.e.run(ctx, req, outputLimit(len(batch.Templates)))
	r.left -= time.Since(start)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			return nil, r.timeoutError()
		}
		if errors.Is(err, errOutOfMemory) {
			return nil, fmt.Errorf("%w of %d MiB (--template-render-memory)", err, r.e.lim.MemoryMiB)
		}
		return nil, err
	}
	if resp.Error != nil {
		if resp.Error.Index < 0 || resp.Error.Index >= len(batch.Templates) || len(resp.Outputs) != resp.Error.Index {
			return nil, protocol.ErrInvalidFrame
		}
		return resp.Outputs, resp.Error
	}
	if len(resp.Outputs) != len(batch.Templates) {
		return nil, protocol.ErrInvalidFrame
	}
	return resp.Outputs, nil
}

func (r *renderer) timeoutError() error {
	return fmt.Errorf("template rendering exceeded its time budget of %s (--template-render-timeout)", r.e.lim.Timeout)
}

// outputLimit bounds the guest's stdout: each template's output is at most
// sprig.MaxGeneratedBytes, base64-encoded in the JSON response.
func outputLimit(templates int) int {
	return templates*(sprig.MaxGeneratedBytes/3*4+1024) + 64<<10
}

var errOutOfMemory = errors.New("template rendering exceeded its memory limit")

// run renders one request in a fresh instance.
func (e *engine) run(ctx context.Context, req []byte, maxStdout int) (protocol.Response, error) {
	stdout := &capWriter{max: maxStdout}
	stderr := &capWriter{max: maxStderrBytes}
	cfg := wazero.NewModuleConfig().
		WithName("").
		WithStdin(bytes.NewReader(req)).
		WithStdout(stdout).
		WithStderr(stderr).
		WithSysWalltime().
		WithSysNanotime().
		WithRandSource(rand.Reader)
	if e.tzSet {
		// The operator sets TZ, not templates: the guest sees nothing else
		// of the host's environment.
		cfg = cfg.WithEnv("TZ", e.tz)
	}
	// No WithSysNanosleep: the default does not sleep. A real sleep blocks in
	// the host, where the context cannot stop it, and held a render 20 s past
	// a 3 s deadline.
	mod, err := e.rt.InstantiateModule(ctx, e.compiled, cfg)
	if mod != nil {
		_ = mod.Close(context.Background())
	}

	if err := outcome(err, ctx.Err() != nil, stderr.buf.String()); err != nil {
		return protocol.Response{}, err
	}
	if stdout.exceeded {
		return protocol.Response{}, errors.New("template rendering wrote more output than allowed")
	}
	return protocol.Read(stdout.buf.Bytes())
}

// outcome classifies how an instance ended: nil when the guest finished, so
// its output is read even if the deadline passed while the host was closing
// it; otherwise why it did not.
func outcome(err error, deadlinePassed bool, stderr string) error {
	var exit *sys.ExitError
	if err == nil || (errors.As(err, &exit) && exit.ExitCode() == 0) {
		return nil
	}
	if deadlinePassed {
		return context.DeadlineExceeded
	}
	if exit == nil {
		return fmt.Errorf("template rendering aborted: %s", firstLine(err.Error()))
	}
	switch exit.ExitCode() {
	case sys.ExitCodeDeadlineExceeded, sys.ExitCodeContextCanceled:
		return context.DeadlineExceeded
	}
	if strings.Contains(stderr, "out of memory") {
		return errOutOfMemory
	}
	return fmt.Errorf("template rendering aborted: %s", fatalLine(stderr, exit.ExitCode()))
}

// capWriter keeps at most max bytes; every write beyond that fails, so the
// guest cannot grow host memory through its output.
type capWriter struct {
	max      int
	buf      bytes.Buffer
	exceeded bool
}

func (w *capWriter) Write(p []byte) (int, error) {
	if w.buf.Len()+len(p) > w.max {
		w.exceeded = true
		return 0, errors.New("output limit exceeded")
	}
	return w.buf.Write(p)
}

func firstLine(s string) string {
	s, _, _ = strings.Cut(s, "\n")
	const limit = 200
	if len(s) > limit {
		s = s[:limit] + "…"
	}
	return s
}

// fatalLine returns the guest runtime's reason for exiting, if it printed one.
func fatalLine(stderr string, code uint32) string {
	for line := range strings.SplitSeq(stderr, "\n") {
		if strings.HasPrefix(line, "fatal error: ") || strings.HasPrefix(line, "panic: ") {
			return firstLine(line)
		}
	}
	return fmt.Sprintf("exit code %d", code)
}
