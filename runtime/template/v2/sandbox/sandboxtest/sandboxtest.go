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

// Package sandboxtest renders templates in the test process, without the
// WebAssembly sandbox, for tests of packages that render templates. Import it
// for its side effect from a _test.go file:
//
//	import _ "github.com/external-secrets/external-secrets/runtime/template/v2/sandbox/sandboxtest"
//
// It runs the same batch code as the sandbox guest, so outputs and template
// errors match, but it enforces no memory or time limit: compiling the guest
// costs about 2 s and 240 MB natively, and over 35 s and 600 MB under the race
// detector, in every test process that renders. The sandbox's limits are tested
// in runtime/template/v2/sandbox. Linking this package into a binary that is
// not a test panics.
package sandboxtest

import (
	"testing"

	"github.com/external-secrets/external-secrets/runtime/template/v2/render"
	"github.com/external-secrets/external-secrets/runtime/template/v2/sandbox/internal/batch"
)

func init() {
	if !testing.Testing() {
		panic("sandboxtest renders templates without the sandbox; it must only be linked into tests")
	}
	render.Override(func() render.Renderer { return renderer{} })
}

type renderer struct{}

func (renderer) Render(b render.Batch) ([][]byte, error) {
	if err := b.Validate(); err != nil {
		return nil, err
	}
	outputs, err := batch.Render(b, nil)
	if err != nil {
		return outputs, err
	}
	return outputs, nil
}
