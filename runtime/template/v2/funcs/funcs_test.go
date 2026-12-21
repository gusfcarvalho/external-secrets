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

package funcs

import (
	"strings"
	"testing"
	"text/template"

	"github.com/stretchr/testify/require"

	"github.com/external-secrets/external-secrets/runtime/template/v2/sprig"
)

// execute renders source with the function map, outside the sandbox.
func execute(name, source string, data any) ([]byte, error) {
	t, err := template.New(name).Option("missingkey=error").Funcs(FuncMap()).Parse(source)
	if err != nil {
		return nil, err
	}
	return Execute(t, data)
}

func TestFuncMapDoesNotExposeExcludedFunctions(t *testing.T) {
	for _, name := range []string{"env", "expandenv", "getHostByName", "fail"} {
		if _, ok := FuncMap()[name]; ok {
			t.Errorf("%s should not be exposed in the template function map", name)
		}
	}
}

func TestExecuteOutputBoundary(t *testing.T) {
	tmpl := template.Must(template.New("test").Parse(`{{ .a }}{{ .b }}`))
	output, err := Execute(tmpl, map[string]string{"a": strings.Repeat("x", sprig.MaxGeneratedBytes-1), "b": "y"})
	require.NoError(t, err)
	require.Len(t, output, sprig.MaxGeneratedBytes)

	output, err = Execute(tmpl, map[string]string{"a": strings.Repeat("x", sprig.MaxGeneratedBytes), "b": "y"})
	require.ErrorContains(t, err, "template output exceeds")
	require.Nil(t, output)

	literal := template.Must(template.New("literal").Parse(strings.Repeat("x", sprig.MaxGeneratedBytes+1)))
	output, err = Execute(literal, nil)
	require.ErrorContains(t, err, "template output exceeds")
	require.Nil(t, output)
}
