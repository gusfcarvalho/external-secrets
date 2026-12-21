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

// Package protocol is the wire format between the template sandbox host and
// its WebAssembly guest. The host writes a JSON render.Batch to the guest's
// stdin; the guest writes one framed Response to stdout and exits 0.
package protocol

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"github.com/external-secrets/external-secrets/runtime/template/v2/render"
)

// The frame is magic, the body length as a big-endian uint64, then the body.
// The host accepts stdout only if it is exactly one frame, so neither an exit
// code of 0 without a result nor stray bytes written by a function pass as a
// successful render.
const magic = "ESO-TEMPLATE-RESPONSE/1\x00"

// Response is the guest's result for one render.Batch.
type Response struct {
	Outputs [][]byte              `json:"outputs"`
	Error   *render.TemplateError `json:"error,omitempty"`
}

// Write writes r as one frame.
func Write(w io.Writer, r Response) error {
	body, err := json.Marshal(r)
	if err != nil {
		return err
	}
	frame := make([]byte, 0, len(magic)+8+len(body))
	frame = append(frame, magic...)
	frame = binary.BigEndian.AppendUint64(frame, uint64(len(body)))
	frame = append(frame, body...)
	_, err = w.Write(frame)
	return err
}

// ErrInvalidFrame means the guest's stdout was not exactly one frame.
var ErrInvalidFrame = errors.New("template sandbox returned no valid result")

// Read decodes stdout, which must be exactly one frame.
func Read(stdout []byte) (Response, error) {
	rest, ok := bytes.CutPrefix(stdout, []byte(magic))
	if !ok || len(rest) < 8 {
		return Response{}, ErrInvalidFrame
	}
	n := binary.BigEndian.Uint64(rest[:8])
	body := rest[8:]
	if uint64(len(body)) != n {
		return Response{}, ErrInvalidFrame
	}
	var r Response
	if err := json.Unmarshal(body, &r); err != nil {
		return Response{}, fmt.Errorf("%w: %w", ErrInvalidFrame, err)
	}
	return r, nil
}
