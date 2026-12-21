```yaml
---
title: Template sandbox
version: v1
authors: Gustavo Carvalho
creation-date: 2026-12-18
status: draft
---
```

# Template sandbox

Templates render in a WebAssembly sandbox inside the controller. Every render
gets a fixed amount of memory, every object a time budget, and the controller
a fixed number of render slots. A template cannot exhaust the controller's
memory or CPU, however it is written and whatever its functions do.

This covers every v2 template: `ExternalSecret` and `PushSecret` templates
(`data`, `metadata`, `templateFrom`, manifest targets), key rewrite transforms
in both resources, and the webhook provider's and generator's URL, body and
header templates. The v1 engine is deprecated and keeps rendering in process.

## Operations

Each reconcile of an `ExternalSecret` or `PushSecret` starts by putting one
renderer in its context (`render.NewContext`). Everything the reconcile renders
takes that renderer from the context: the target templates through an
`Executor`, rewrite transforms through `RenderEach`, and the webhook
provider's and generator's templates through `RenderNested`. The `Executor`
sends all the templates of one call to the sandbox
as one batch, together with the data they read, in key order. The sandbox
waits for a free render slot, starts a fresh instance of the guest module
with the render's memory, writes the batch to the guest's stdin and reads the
outputs from its stdout. The guest parses each distinct template once, renders
them in order and stops at the first error.

The time budget belongs to the object. It starts at the object's first batch
and is shared by all its batches, whichever code renders them, so an object
with many templates, rewrites or webhook calls gets no more time than an
object with one template. Time spent waiting for a slot is not
charged.

An instance ends in one of four ways, and only the first produces output:

- It finishes: the outputs are returned, even if the deadline passed while the
  host was closing it.
- The deadline passes: the render fails with a time-budget error. wazero stops
  the guest mid-loop when its context ends.
- It runs out of memory: the render fails with a memory-limit error naming the
  allocation.
- It crashes, for example from a panic in a function: the render fails with
  the guest runtime's reason.

Whatever happens, the instance and everything it allocated are gone after the
render. Nothing the guest does reaches the next render or the controller.

Three functions run on the host because they are slow or memory-hungry in
WebAssembly: RSA and DSA key generation (`genPrivateKey`, `genCA` and friends)
and the scrypt step of `derivePassword`. Their cost does not depend on
template input: key sizes and scrypt parameters are fixed, and their inputs
are bounded. Each checks the render's context before starting, so a loop of
calls ends at most one call after the deadline.

### Rendering an ExternalSecret

```mermaid
sequenceDiagram
    participant R as ExternalSecret reconciler
    participant E as v2.Executor
    participant S as sandbox renderer
    participant G as guest instance
    participant H as host functions

    R->>R: ctx = render.NewContext(ctx) (one renderer per reconcile)
    R->>E: NewExecutor(ctx)
    R->>E: Execute(templates, data, scope, target)
    E->>S: Render(Batch) (templates in key order)
    S->>S: wait for a render slot (not charged)
    S->>G: instantiate with --template-render-memory, stdin = Batch
    G->>G: parse each distinct template once
    G->>H: genPrivateKey / derivePassword (if called)
    H-->>G: key or derived bytes
    G-->>S: stdout = Response{Outputs, Error}
    S-->>E: outputs, or TemplateError{Index, Phase, Message}
    E-->>R: values applied to the target, or the error
```

### A template that exceeds a limit

```mermaid
sequenceDiagram
    participant R as reconciler
    participant S as sandbox renderer
    participant G as guest instance

    R->>S: Render(Batch)
    S->>G: instantiate (32 MiB, budget left: 10 s)
    G->>G: allocates without bound
    G-->>S: exit: out of memory
    S->>S: close instance, free its memory
    S-->>R: "template rendering exceeded its memory limit of 32 MiB (--template-render-memory)"
    R->>R: status condition with the error, requeue
```

## Limits

| Limit | Default | Applies to |
|---|---|---|
| `--template-render-timeout` | `10s` | All batches of one object. |
| `--template-render-memory` | `32` MiB (16 to 4096) | One render, whatever its input. |
| `--template-max-concurrent-renders` | `1` | The controller. The `ExternalSecret` and `PushSecret` controllers each run `--concurrent` workers, and a worker renders one batch at a time, so more than 2 × `--concurrent` slots are never used. |

The templates can therefore hold at most
`--template-max-concurrent-renders` × `--template-render-memory` of the
controller's memory: 32 MiB by default. The host functions add one call per
slot at most: 32 MiB for scrypt, less for key generation.

The default memory is sized for the heaviest common template: 100 KiB of YAML
through `fromYaml`. Measured minimums on the guest:

| Template | Minimum |
|---|---|
| Guest runtime and data | 9 MiB |
| 256 B condition, certificate chain through `filterPEM`, PKCS#12 to PEM | 9–10 MiB |
| 100 KiB echoed | 11 MiB |
| 100 KiB through `fromJson \| toJson` | 13 MiB |
| 50 keys of 2 KiB | 15 MiB |
| 1 MiB echoed | 17 MiB |
| 1 MiB through `fromJson` | 29 MiB |
| 100 KiB through `fromYaml \| toYaml` | 30 MiB |
| 1 MiB through `fromYaml` | 247 MiB |
| `derivePassword` | runs on the host (41 MiB in the guest) |

The time budget assumes wazero's compiler, which supports amd64 and arm64. On
other architectures (ppc64le and s390x among the published images) wazero
interprets the guest. Measured on one arm64 core, with the interpreter forced,
a fresh instance per render, at the default memory:

| Template | Compiler | Interpreter |
|---|---|---|
| Empty | 12 ms | 83 ms |
| 10 keys | 20 ms | 179 ms |
| 50 keys of 2 KiB | 144 ms | 1.4 s |
| 100 KiB through `fromJson` | 97 ms | 0.97 s |
| 100 KiB through `fromYaml` | 361 ms | 4.1 s |
| `htpasswd` with bcrypt | 115 ms | 6.5 s |
| `derivePassword` (host) | 87 ms | 160 ms |
| 1 MiB through `fromJson` | 0.93 s | 11.1 s |

The default stays 10 s on every architecture: the budget bounds how long one
object holds a render slot, and the slots bound CPU whichever engine runs. The
templating guide tells operators of other architectures to raise
`--template-render-timeout` for heavy templates. Compiling the guest takes
0.2 s instead of 2.4 s with the interpreter, but holds about 300 MiB of heap
instead of 120 MiB.

Each template's output is still limited to 1 MiB (`sprig.MaxGeneratedBytes`),
and the guest's stdout and stderr are capped, so the guest cannot grow host
memory through its output either.

## Data model

A batch is what crosses into the sandbox. It is JSON on the guest's stdin.

```go
package render

// Batch is the templates of one call and the data they read.
type Batch struct {
	// LeftDelim and RightDelim default to "{{" and "}}".
	LeftDelim  string
	RightDelim string
	Data       []Data
	Templates  []Template
}

// Data is one set of template data: flat for ExternalSecret and PushSecret
// templates (.key), nested for webhook templates (.remoteRef.key).
type Data struct {
	Flat   map[string][]byte
	Nested map[string]map[string][]byte
}

type Template struct {
	Name   string // appears in error messages
	Source []byte
	Data   int // index into Batch.Data
	// MissingKeyError makes a missing key fail the render instead of
	// printing "<no value>".
	MissingKeyError bool
}

// TemplateError is a template's own failure, as opposed to a sandbox limit.
type TemplateError struct {
	Index   int   // the failed template; outputs before it are returned
	Phase   Phase // "parse" or "execute"
	Message string
}

// Renderer renders batches within one object's time budget.
type Renderer interface {
	Render(Batch) ([][]byte, error)
}

// NewContext carries a new Renderer for one object's reconcile; FromContext
// returns it, or a new Renderer with its own budget if ctx carries none.
func NewContext(ctx context.Context) context.Context
func FromContext(ctx context.Context) Renderer
```

The guest answers with one frame on stdout, behind a magic prefix so stray
output from a function cannot pass for a result:

```go
package protocol

type Response struct {
	Outputs [][]byte
	Error   *render.TemplateError
}
```

The host functions are imported by the guest from the `eso_template` module.
Each returns a length, or a negative status (invalid argument, buffer too
small, canceled, failed):

```go
//go:wasmimport eso_template generate_rsa_key
func hostGenerateRSAKey(bits uint32, buf unsafe.Pointer, bufLen uint32) int32

//go:wasmimport eso_template generate_dsa_key
func hostGenerateDSAKey(buf unsafe.Pointer, bufLen uint32) int32

//go:wasmimport eso_template derive_master_key
func hostDeriveMasterKey(password unsafe.Pointer, passwordLen uint32, salt unsafe.Pointer, saltLen uint32, out unsafe.Pointer) int32
```

## Code layout

| Package | Role |
|---|---|
| `runtime/template/v2` | `Executor`, `RenderEach` (rewrites), `RenderNested` (webhook). Builds batches; holds no function map. |
| `runtime/template/v2/funcs` | The function map and bounded execution. Compiled into the guest, so it must not need the host or import Kubernetes packages. |
| `runtime/template/v2/sprig` | Vendored sprig. Key generation and scrypt call the host when built for `wasip1`. |
| `runtime/template/v2/render` | The renderer registry, and the object's renderer carried in a context (`NewContext`, `FromContext`). Renderers fail with `ErrNoSandbox` when nothing is registered. |
| `runtime/template/v2/sandbox` | The host: wazero runtime, limits, host functions. `guest/` is the WebAssembly module; `sandboxtest` renders in process for other packages' tests. |

Importing `runtime/template/v2/sandbox` links the sandbox into a binary. The
controller (`pkg/register`) and esoctl import it; nothing else does. Providers
and generators reach templates only through `runtime/template/v2`, which no
longer imports the function map, so 44 provider, generator and e2e modules
drop sprig and jwx from their `go.mod`. `github.com/tetratelabs/wazero` is
added to the `runtime` module and its depguard allowlist; it is pure Go with
no dependencies of its own.

The guest module (about 14 MB) is built by `make generate`
(`make template.sandbox`), embedded in the binary and not committed. The
image builds, esoctl's GoReleaser hook and Tilt build it first. The controller
compiles it at startup (`sandbox.Init`, about 2.4 s) and exits if the binary
was built without it, rather than failing every object's templates; later
renders start an instance in about 13 ms. The guest embeds the time zone
database (about 0.4 MB), and the host passes it the controller's `TZ`, the
only part of the host's environment it sees.

## Testing

- `runtime/template/v2/sandbox` tests run the real guest: limits, outcomes, host
  functions, and an attack suite. The suite runs a test build of the guest
  (`-tags esosandboxtest`) that adds deliberately badly written functions
  (`unsafeCat`, `unsafeRepeat`, `unsafeSpin`, `unsafeRecurse`, `unsafeLeak`,
  ...). They stand in for any function added later: each must fail on its own
  and leave the sandbox rendering.
- Compiling the guest under `-race` takes about 36 s and 1.7 GiB per test
  process, so `make test` skips those tests. `make test.sandbox` runs them, and
  CI runs it in `.github/workflows/template-sandbox.yml` when
  `runtime/template/`, the runtime module's dependencies, the Go toolchain or
  the Makefile change.
- Tests of other packages that render templates blank-import
  `runtime/template/v2/sandbox/sandboxtest`. It renders in process with the
  guest's own batch code and panics outside tests.
- Every templated example in `docs/` was rendered through the controllers'
  template code against both the in-process engine and the sandbox, with the
  same data. All examples that rendered before render the same output.

## Compatibility

- Template syntax, functions, output and error messages are unchanged.
- Templates that parse more than about 100 KiB of YAML with `fromYaml` need
  `--template-render-memory` raised.
- Times render in the zone that the controller's `TZ` names, as before. A
  controller that gets its zone from `/etc/localtime` instead of `TZ` now
  renders in UTC: the guest has no file system.
- A single object's templates now share one 10 s budget. Rendering that took
  longer before, such as generating many RSA keys in one object, fails with a
  time-budget error.
- On architectures without wazero's compiler, such as ppc64le and s390x,
  heavy templates take about 10 times longer and may need
  `--template-render-timeout` raised (see Limits).

## Alternatives and rationale

**Fixing functions one by one.** Every template DoS report so far was fixed by
bounding the function involved. Each new function needs the same review, and
combinations of bounded functions are still unbounded. The sandbox bounds
the class instead of each instance.

**In-process timeouts.** A goroutine with a deadline cannot be stopped, and Go
has no per-goroutine memory limit, so a runaway template keeps running and
allocating after the render has failed.

**A separate process or sidecar.** It would isolate as well, at the cost of a
second container, IPC and its own resource settings. wazero gives the same
isolation in process: pure Go without cgo, a hard memory cap per instance, and
guest code stopped when its context ends.

**Memory proportional to input.** The first version sized each render from its
input. A fixed allocation is simpler to reason about and to configure, and the
measurements show input size is a poor predictor: 1 MiB of JSON needs less
than 100 KiB of YAML.

**One render slot by default.** Renders run on reconcile workers, one at a
time each, so 2 × `--concurrent` slots would never make a worker wait. With
the default `--concurrent=1`, measured with `ExternalSecrets` only, one slot
renders as fast as two, and the second only holds memory. With more workers
one slot caps throughput: three small templates per object reached 70
reconciles/s at 4 workers, against 204 with 8 slots. An operator who raises
`--concurrent` raises the flag with it.

**Reusing instances.** A fresh instance per batch costs about 13 ms. Reusing one
would let a render see the previous render's memory, and that memory holds
another object's secrets.

**One batch per call.** A per-key instance would multiply the instantiation and
memory cost by the number of keys. Sorting the keys makes the reported error
and the winner of overlapping map-scope keys deterministic; both used to
depend on map iteration order.
