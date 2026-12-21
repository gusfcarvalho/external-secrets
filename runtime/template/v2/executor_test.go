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

package template

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"

	esapi "github.com/external-secrets/external-secrets/apis/externalsecrets/v1"
	"github.com/external-secrets/external-secrets/runtime/template/v2/render"
)

// recorder renders each template as its source and records the batches.
type recorder struct{ batches []render.Batch }

func (r *recorder) Render(b render.Batch) ([][]byte, error) {
	r.batches = append(r.batches, b)
	out := make([][]byte, len(b.Templates))
	for i, t := range b.Templates {
		out[i] = t.Source
	}
	return out, nil
}

func withRecorder(t *testing.T) (*[]*recorder, func() int) {
	t.Helper()
	var created []*recorder
	previous := render.Override(func() render.Renderer {
		r := &recorder{}
		created = append(created, r)
		return r
	})
	t.Cleanup(func() { render.Override(previous) })
	return &created, func() int { return len(created) }
}

func TestExecutorSharesOneRendererPerObject(t *testing.T) {
	created, count := withRecorder(t)
	tpl := map[string][]byte{"b": []byte("2"), "a": []byte("1"), "c": []byte("3")}

	ctx := render.NewContext(context.Background())
	e := NewExecutor(ctx)
	require.NoError(t, e.Execute(tpl, nil, esapi.TemplateScopeValues, esapi.TemplateTargetData, &corev1.Secret{}, esapi.ExternalSecretDecodeNone))
	require.NoError(t, e.Execute(tpl, nil, esapi.TemplateScopeValues, esapi.TemplateTargetLabels, &corev1.Secret{}, esapi.ExternalSecretDecodeNone))
	// One renderer, so one time budget, for both calls; each call is one batch
	// with every key, in key order, sharing one data set.
	require.Equal(t, 1, count())
	r := (*created)[0]
	require.Len(t, r.batches, 2)
	require.Len(t, r.batches[0].Data, 1)
	names := make([]string, 0, len(r.batches[0].Templates))
	for _, tmpl := range r.batches[0].Templates {
		names = append(names, tmpl.Name)
		require.True(t, tmpl.MissingKeyError)
	}
	require.Equal(t, []string{"a", "b", "c"}, names)

	// The package-level Execute is one object per call.
	require.NoError(t, Execute(tpl, nil, esapi.TemplateScopeValues, esapi.TemplateTargetData, &corev1.Secret{}, esapi.ExternalSecretDecodeNone))
	require.Equal(t, 2, count())
}

// TestEveryEntryPointUsesTheObjectsRenderer checks that rewrites and webhook
// templates do not get a time budget of their own: everything rendered with
// one object's context goes to its one renderer.
func TestEveryEntryPointUsesTheObjectsRenderer(t *testing.T) {
	created, count := withRecorder(t)
	ctx := render.NewContext(context.Background())

	require.NoError(t, NewExecutor(ctx).Execute(map[string][]byte{"k": []byte("v")}, nil, esapi.TemplateScopeValues, esapi.TemplateTargetData, &corev1.Secret{}, esapi.ExternalSecretDecodeNone))
	_, err := RenderEach(ctx, "t", "{{ .value }}", []map[string]string{{"value": "a"}})
	require.NoError(t, err)
	_, err = RenderNested(ctx, "t", "{{ .auth.token }}", map[string]map[string]string{"auth": {"token": "x"}})
	require.NoError(t, err)
	require.Equal(t, 1, count())
	require.Len(t, (*created)[0].batches, 3)

	// A context without a renderer gets a new one, with its own budget, per call.
	_, err = RenderEach(context.Background(), "t", "{{ .value }}", []map[string]string{{"value": "a"}})
	require.NoError(t, err)
	_, err = RenderEach(context.Background(), "t", "{{ .value }}", []map[string]string{{"value": "a"}})
	require.NoError(t, err)
	require.Equal(t, 3, count())
}

func TestTemplateErrorsKeepTheirFormat(t *testing.T) {
	for _, tc := range []struct {
		name, source, want string
	}{
		{"parse", "{{ .a ", "unable to execute template at key k: unable to parse template at key k: template: k:1: unclosed action"},
		{"execute", "{{ .missing }}", "unable to execute template at key k: unable to execute template at key k: template: k:1:3: executing \"k\" at <.missing>: map has no entry for key \"missing\""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := Execute(map[string][]byte{"k": []byte(tc.source)}, map[string][]byte{}, esapi.TemplateScopeValues, esapi.TemplateTargetData, &corev1.Secret{}, esapi.ExternalSecretDecodeNone)
			require.EqualError(t, err, tc.want)
		})
	}
}

func TestRenderHelpers(t *testing.T) {
	out, err := RenderEach(context.Background(), "t", "{{ .value | upper }}", []map[string]string{{"value": "a"}, {"value": "b"}})
	require.NoError(t, err)
	require.Equal(t, [][]byte{[]byte("A"), []byte("B")}, out)

	_, err = RenderEach(context.Background(), "t", "{{ .value | fail }}", []map[string]string{{"value": "a"}})
	var te *render.TemplateError
	require.ErrorAs(t, err, &te)
	require.Equal(t, render.PhaseParse, te.Phase)

	got, err := RenderNested(context.Background(), "t", "{{ .auth.token }}-{{ .missing }}", map[string]map[string]string{"auth": {"token": "x"}})
	require.NoError(t, err)
	require.Equal(t, "x-<no value>", string(got))
}
