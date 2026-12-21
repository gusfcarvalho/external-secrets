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

type fixed struct{}

func (fixed) Render(Batch) ([][]byte, error) { return [][]byte{[]byte("ok")}, nil }

func TestRegistry(t *testing.T) {
	previous := Register(nil)
	t.Cleanup(func() { Register(previous) })

	_, err := New().Render(Batch{})
	require.ErrorIs(t, err, ErrNoSandbox)

	require.Nil(t, Register(func() Renderer { return fixed{} }))
	out, err := New().Render(Batch{})
	require.NoError(t, err)
	require.Equal(t, [][]byte{[]byte("ok")}, out)
}

func TestValidate(t *testing.T) {
	b := Batch{Data: []Data{{}}, Templates: []Template{{Data: 0}}}
	require.NoError(t, b.Validate())
	b.Templates = append(b.Templates, Template{Data: 1})
	require.ErrorContains(t, b.Validate(), "refers to data set 1")
	b.Templates[1].Data = -1
	require.Error(t, b.Validate())
}
