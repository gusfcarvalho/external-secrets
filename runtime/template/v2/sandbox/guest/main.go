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

// Command guest renders templates inside the template sandbox. It is built for
// GOOS=wasip1 GOARCH=wasm by go generate in runtime/template/v2/sandbox and
// embedded in the controller. It reads a JSON render.Batch from stdin and
// writes one protocol frame to stdout.
package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"

	"github.com/external-secrets/external-secrets/runtime/template/v2/render"
	"github.com/external-secrets/external-secrets/runtime/template/v2/sandbox/internal/batch"
	"github.com/external-secrets/external-secrets/runtime/template/v2/sandbox/internal/protocol"
)

func main() {
	setLocal(os.LookupEnv("TZ"))
	os.Exit(run(os.Stdin, os.Stdout, os.Stderr))
}

func run(stdin io.Reader, stdout, stderr io.Writer) int {
	var req render.Batch
	if err := json.NewDecoder(stdin).Decode(&req); err != nil {
		_, _ = fmt.Fprintln(stderr, "decode request:", err)
		return 2
	}
	outputs, renderErr := batch.Render(req, extraFuncs)
	if err := protocol.Write(stdout, protocol.Response{Outputs: outputs, Error: renderErr}); err != nil {
		_, _ = fmt.Fprintln(stderr, "write response:", err)
		return 2
	}
	return 0
}
