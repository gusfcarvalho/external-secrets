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

package render

import (
	"testing"

	"github.com/stretchr/testify/require"
)

type named string

func (n named) Render(Batch) ([][]byte, error) { return [][]byte{[]byte(n)}, nil }

func TestOverrideTakesPrecedence(t *testing.T) {
	prevRegistered := Register(func() Renderer { return named("sandbox") })
	t.Cleanup(func() { Register(prevRegistered) })
	prevOverride := Override(func() Renderer { return named("test") })

	out, err := New().Render(Batch{})
	require.NoError(t, err)
	require.Equal(t, "test", string(out[0]))

	Override(prevOverride)
	out, err = New().Render(Batch{})
	require.NoError(t, err)
	require.Equal(t, "sandbox", string(out[0]))
}
