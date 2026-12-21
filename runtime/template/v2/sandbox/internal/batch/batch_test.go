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

package batch

import (
	"testing"
	tpl "text/template"

	"github.com/stretchr/testify/require"

	"github.com/external-secrets/external-secrets/runtime/template/v2/render"
)

func TestRenderReusesParsedTemplateWithOwnData(t *testing.T) {
	// The three templates are parsed once and executed with their own data.
	b := render.Batch{Templates: make([]render.Template, 3)}
	for i := range b.Templates {
		b.Data = append(b.Data, render.Data{Flat: map[string][]byte{"value": {byte('a' + i)}}})
		b.Templates[i] = render.Template{Name: "t", Source: []byte("{{ .value | upper }}"), Data: i}
	}
	out, err := Render(b, nil)
	require.Nil(t, err)
	require.Equal(t, [][]byte{[]byte("A"), []byte("B"), []byte("C")}, out)
}

func TestRenderData(t *testing.T) {
	out, err := Render(render.Batch{
		Data: []render.Data{{}, {Flat: map[string][]byte{}}, {Nested: map[string]map[string][]byte{"a": {"b": []byte("c")}}}},
		Templates: []render.Template{
			{Name: "none", Source: []byte("{{ . }}")},
			{Name: "empty", Source: []byte("{{ len . }}"), Data: 1},
			{Name: "nested", Source: []byte("{{ .a.b }}"), Data: 2},
		},
	}, nil)
	require.Nil(t, err)
	require.Equal(t, [][]byte{[]byte("<no value>"), []byte("0"), []byte("c")}, out)
}

func TestRenderStopsAtFirstFailure(t *testing.T) {
	out, err := Render(render.Batch{
		Data: []render.Data{{Flat: map[string][]byte{"a": []byte("1")}}},
		Templates: []render.Template{
			{Name: "ok", Source: []byte("{{ .a }}"), MissingKeyError: true},
			{Name: "bad", Source: []byte("{{ .b }}"), MissingKeyError: true},
			{Name: "never", Source: []byte("{{ .a }}")},
		},
	}, nil)
	require.NotNil(t, err)
	require.Equal(t, 1, err.Index)
	require.Equal(t, render.PhaseExecute, err.Phase)
	require.Equal(t, [][]byte{[]byte("1")}, out)

	_, err = Render(render.Batch{Templates: []render.Template{{Data: 1}}}, nil)
	require.NotNil(t, err)
	require.Equal(t, -1, err.Index)
}

func TestRenderExtraFunctions(t *testing.T) {
	out, err := Render(render.Batch{
		Data:      []render.Data{{}},
		Templates: []render.Template{{Name: "t", Source: []byte("{{ extra }}")}},
	}, tpl.FuncMap{"extra": func() string { return "x" }})
	require.Nil(t, err)
	require.Equal(t, [][]byte{[]byte("x")}, out)
}
