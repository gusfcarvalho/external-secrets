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
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"

	esapi "github.com/external-secrets/external-secrets/apis/externalsecrets/v1"
	v2 "github.com/external-secrets/external-secrets/runtime/template/v2"
	"github.com/external-secrets/external-secrets/runtime/template/v2/render"
)

// TestV2RendersThroughTheSandbox runs the template package's entry points
// against the real guest. Other packages' tests render in process
// (sandboxtest), so this is where the two are checked together.
func TestV2RendersThroughTheSandbox(t *testing.T) {
	e := newTestEngine(t, Limits{Timeout: time.Second, MemoryMiB: defaultMemoryMiB})
	previous := render.Register(e.newRenderer)
	t.Cleanup(func() { render.Register(previous) })

	secret := &corev1.Secret{}
	err := v2.Execute(
		map[string][]byte{"user": []byte("{{ .name | upper }}"), "pass": []byte("{{ .pw | b64enc }}")},
		map[string][]byte{"name": []byte("eso"), "pw": []byte("s3cret")},
		esapi.TemplateScopeValues, esapi.TemplateTargetData, secret, esapi.ExternalSecretDecodeNone)
	require.NoError(t, err)
	require.Equal(t, map[string][]byte{"user": []byte("ESO"), "pass": []byte("czNjcmV0")}, secret.Data)

	err = v2.Execute(map[string][]byte{"k": []byte("{{ .missing }}")}, map[string][]byte{},
		esapi.TemplateScopeValues, esapi.TemplateTargetData, &corev1.Secret{}, esapi.ExternalSecretDecodeNone)
	require.ErrorContains(t, err, `unable to execute template at key k: unable to execute template at key k: template: k:1:3: executing "k" at <.missing>: map has no entry for key "missing"`)

	keys, err := v2.RenderEach(context.Background(), "t", "{{ .value | lower }}", []map[string]string{{"value": "A"}, {"value": "B"}})
	require.NoError(t, err)
	require.Equal(t, [][]byte{[]byte("a"), []byte("b")}, keys)

	body, err := v2.RenderNested(context.Background(), "webhook", `{"t":"{{ .auth.token }}"}`, map[string]map[string]string{"auth": {"token": "x"}})
	require.NoError(t, err)
	require.Equal(t, `{"t":"x"}`, string(body))

	// One context is one object: a template that spins uses the budget of
	// every later render with that context, whichever entry point renders it.
	ctx := render.NewContext(context.Background())
	ex := v2.NewExecutor(ctx)
	err = ex.Execute(map[string][]byte{"k": []byte("{{ unsafeSpin }}")}, nil,
		esapi.TemplateScopeValues, esapi.TemplateTargetData, &corev1.Secret{}, esapi.ExternalSecretDecodeNone)
	require.ErrorContains(t, err, "time budget of 1s")
	err = ex.Execute(map[string][]byte{"k": []byte("ok")}, nil,
		esapi.TemplateScopeValues, esapi.TemplateTargetData, &corev1.Secret{}, esapi.ExternalSecretDecodeNone)
	require.ErrorContains(t, err, "time budget of 1s")
	_, err = v2.RenderEach(ctx, "t", "{{ .value }}", []map[string]string{{"value": "a"}})
	require.ErrorContains(t, err, "time budget of 1s")
	_, err = v2.RenderNested(ctx, "webhook", "ok", nil)
	require.ErrorContains(t, err, "time budget of 1s")
}
