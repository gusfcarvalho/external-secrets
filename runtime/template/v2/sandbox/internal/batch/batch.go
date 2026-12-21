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

// Package batch renders a render.Batch in the current process. The sandbox
// guest runs it inside WebAssembly; sandboxtest runs it directly for tests of
// other packages. Sharing it keeps the two from drifting apart.
package batch

import (
	tpl "text/template"

	"github.com/external-secrets/external-secrets/runtime/template/v2/funcs"
	"github.com/external-secrets/external-secrets/runtime/template/v2/render"
)

// Render renders the templates in order and stops at the first failure,
// returning the outputs before it and a *render.TemplateError. extra adds
// functions to the function map; only the test guest sets it.
func Render(batch render.Batch, extra tpl.FuncMap) ([][]byte, *render.TemplateError) {
	outputs := make([][]byte, 0, len(batch.Templates))
	if err := batch.Validate(); err != nil {
		return outputs, &render.TemplateError{Index: -1, Phase: render.PhaseParse, Message: err.Error()}
	}
	data := make([]any, len(batch.Data))
	for i, d := range batch.Data {
		data[i] = asStrings(d)
	}
	// Parse each distinct template once: binding the function map costs a
	// reflection check per function, and a rewrite renders one template once
	// per key.
	type parseKey struct {
		name, source    string
		missingKeyError bool
	}
	parsed := map[parseKey]*tpl.Template{}
	for i, t := range batch.Templates {
		key := parseKey{t.Name, string(t.Source), t.MissingKeyError}
		tmpl, ok := parsed[key]
		if !ok {
			var err error
			tmpl, err = parse(t, batch.LeftDelim, batch.RightDelim, extra)
			if err != nil {
				return outputs, &render.TemplateError{Index: i, Phase: render.PhaseParse, Message: err.Error()}
			}
			parsed[key] = tmpl
		}
		out, err := funcs.Execute(tmpl, data[t.Data])
		if err != nil {
			return outputs, &render.TemplateError{Index: i, Phase: render.PhaseExecute, Message: err.Error()}
		}
		outputs = append(outputs, out)
	}
	return outputs, nil
}

func parse(t render.Template, leftDelim, rightDelim string, extra tpl.FuncMap) (*tpl.Template, error) {
	tmpl := tpl.New(t.Name)
	if t.MissingKeyError {
		tmpl = tmpl.Option("missingkey=error")
	}
	tmpl = tmpl.Funcs(funcs.FuncMap())
	if extra != nil {
		tmpl = tmpl.Funcs(extra)
	}
	return tmpl.Delims(leftDelim, rightDelim).Parse(string(t.Source))
}

// asStrings returns the data as the string maps templates have always seen.
func asStrings(d render.Data) any {
	switch {
	case d.Nested != nil:
		out := make(map[string]map[string]string, len(d.Nested))
		for k, inner := range d.Nested {
			m := make(map[string]string, len(inner))
			for ik, v := range inner {
				m[ik] = string(v)
			}
			out[k] = m
		}
		return out
	case d.Flat != nil:
		out := make(map[string]string, len(d.Flat))
		for k, v := range d.Flat {
			out[k] = string(v)
		}
		return out
	}
	return nil
}
