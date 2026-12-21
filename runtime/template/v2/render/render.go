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

// Package render is the boundary between code that renders templates and the
// sandbox that executes them (runtime/template/v2/sandbox). It has no
// dependencies, so packages that render templates do not link the sandbox and
// its WebAssembly runtime: a binary links it by importing the sandbox package,
// which registers itself here.
package render

import (
	"context"
	"errors"
	"fmt"
	"sync"
)

// Data is what a template sees as ".". Values are bytes because secret data
// need not be valid UTF-8; the template sees them as strings. At most one field
// is set; neither means no data.
type Data struct {
	Flat   map[string][]byte            `json:"flat"`
	Nested map[string]map[string][]byte `json:"nested,omitempty"`
}

// Template is one template of a Batch.
type Template struct {
	// Name appears in template error messages.
	Name   string `json:"name"`
	Source []byte `json:"source"`
	// Data indexes Batch.Data.
	Data int `json:"data"`
	// MissingKeyError makes a reference to a missing map key fail the render
	// (text/template option missingkey=error) instead of printing "<no value>".
	MissingKeyError bool `json:"missingKeyError,omitempty"`
}

// Batch is a set of templates rendered together, in order. Rendering stops at
// the first template that fails.
type Batch struct {
	// LeftDelim and RightDelim default to "{{" and "}}".
	LeftDelim  string     `json:"leftDelim,omitempty"`
	RightDelim string     `json:"rightDelim,omitempty"`
	Data       []Data     `json:"data"`
	Templates  []Template `json:"templates"`
}

// Phase says whether a template failed to parse or to execute.
type Phase string

// Phases of a TemplateError.
const (
	// PhaseParse means the template did not parse.
	PhaseParse Phase = "parse"
	// PhaseExecute means the template parsed and failed while rendering.
	PhaseExecute Phase = "execute"
)

// TemplateError reports the template of a Batch that failed. Templates before
// it rendered; templates after it were not rendered.
type TemplateError struct {
	Index   int    `json:"index"`
	Phase   Phase  `json:"phase"`
	Message string `json:"message"`
}

func (e *TemplateError) Error() string {
	return e.Message
}

// Renderer renders the batches of one object. Its time budget spans all of
// them, so one object cannot hold a worker for longer than the budget however
// many templates it has. A Renderer is safe for concurrent use; its renders
// then run one at a time.
type Renderer interface {
	// Render returns the output of each template. On a *TemplateError it
	// returns the outputs of the templates before the failed one.
	Render(Batch) ([][]byte, error)
}

// ErrNoSandbox is returned when no sandbox is linked into the binary.
// Templates are never rendered outside the sandbox.
var ErrNoSandbox = errors.New("template rendering is unavailable: the template sandbox is not linked into this binary")

var (
	mu       sync.RWMutex
	factory  func() Renderer
	override func() Renderer
)

// Register installs the function that creates a Renderer for each object and
// returns the one it replaces.
func Register(newRenderer func() Renderer) func() Renderer {
	mu.Lock()
	defer mu.Unlock()
	previous := factory
	factory = newRenderer
	return previous
}

// Override installs a Renderer factory that takes precedence over the
// registered one, whatever the order of package initialization. It is for
// runtime/template/v2/sandbox/sandboxtest, which refuses to run outside a test
// binary. It returns the override it replaces.
func Override(newRenderer func() Renderer) func() Renderer {
	mu.Lock()
	defer mu.Unlock()
	previous := override
	override = newRenderer
	return previous
}

// New returns a Renderer for one object.
func New() Renderer {
	mu.RLock()
	defer mu.RUnlock()
	if override != nil {
		return override()
	}
	if factory == nil {
		return unavailable{}
	}
	return factory()
}

type contextKey struct{}

// NewContext returns a copy of ctx that carries a new Renderer. Call it once per
// object, at the start of its reconcile: every render that takes its Renderer
// from the returned context (FromContext) then shares one time budget,
// whichever package renders, so an object cannot reset the budget by spreading
// its templates over several renders.
func NewContext(ctx context.Context) context.Context {
	return context.WithValue(ctx, contextKey{}, New())
}

// FromContext returns the Renderer that ctx carries (NewContext), or a new
// Renderer, with a time budget of its own, if it carries none.
func FromContext(ctx context.Context) Renderer {
	if r, ok := ctx.Value(contextKey{}).(Renderer); ok {
		return r
	}
	return New()
}

type unavailable struct{}

func (unavailable) Render(Batch) ([][]byte, error) {
	return nil, ErrNoSandbox
}

// Validate checks that every template refers to existing data.
func (b *Batch) Validate() error {
	for i, t := range b.Templates {
		if t.Data < 0 || t.Data >= len(b.Data) {
			return fmt.Errorf("template %d refers to data set %d of %d", i, t.Data, len(b.Data))
		}
	}
	return nil
}
