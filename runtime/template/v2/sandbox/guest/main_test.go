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

package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/external-secrets/external-secrets/runtime/template/v2/sandbox/internal/protocol"
)

func TestRun(t *testing.T) {
	var stdout, stderr bytes.Buffer
	req := `{"data":[{"flat":{"a":"aGk="}}],"templates":[{"name":"t","source":"e3sgLmEgfX0=","data":0}]}`
	require.Equal(t, 0, run(strings.NewReader(req), &stdout, &stderr))
	resp, err := protocol.Read(stdout.Bytes())
	require.NoError(t, err)
	require.Equal(t, [][]byte{[]byte("hi")}, resp.Outputs)

	stdout.Reset()
	require.Equal(t, 2, run(strings.NewReader("not json"), &stdout, &stderr))
	require.Empty(t, stdout.Bytes())
}
