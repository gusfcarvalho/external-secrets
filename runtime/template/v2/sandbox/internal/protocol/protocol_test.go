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

package protocol

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/external-secrets/external-secrets/runtime/template/v2/render"
)

func TestFrame(t *testing.T) {
	resp := Response{Outputs: [][]byte{{0xff, 0x00}, []byte("ok")}, Error: &render.TemplateError{Index: 2, Phase: render.PhaseExecute, Message: "boom"}}
	var buf bytes.Buffer
	require.NoError(t, Write(&buf, resp))
	got, err := Read(buf.Bytes())
	require.NoError(t, err)
	require.Equal(t, resp, got)

	frame := buf.Bytes()
	for name, stdout := range map[string][]byte{
		"empty":             nil,
		"bytes before":      append([]byte("stray"), frame...),
		"bytes after":       append(append([]byte{}, frame...), 'x'),
		"truncated":         frame[:len(frame)-1],
		"no body":           frame[:len(magic)+4],
		"length overstated": append([]byte(magic), 0, 0, 0, 0, 0, 0, 0, 9, '{', '}'),
	} {
		t.Run(name, func(t *testing.T) {
			_, err := Read(stdout)
			require.ErrorIs(t, err, ErrInvalidFrame)
		})
	}
}
