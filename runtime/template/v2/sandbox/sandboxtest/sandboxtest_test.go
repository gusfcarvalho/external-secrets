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

package sandboxtest

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/external-secrets/external-secrets/runtime/template/v2/render"
)

func TestOverridesTheRegisteredRenderer(t *testing.T) {
	out, err := render.New().Render(render.Batch{
		Data:      []render.Data{{Flat: map[string][]byte{"a": []byte("x")}}},
		Templates: []render.Template{{Name: "t", Source: []byte("{{ .a | upper }}"), MissingKeyError: true}},
	})
	require.NoError(t, err)
	require.Equal(t, [][]byte{[]byte("X")}, out)

	_, err = render.New().Render(render.Batch{Templates: []render.Template{{Name: "t", Source: []byte("{{ .a ")}}, Data: []render.Data{{}}})
	var te *render.TemplateError
	require.ErrorAs(t, err, &te)
	require.Equal(t, render.PhaseParse, te.Phase)
}
