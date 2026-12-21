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
	"bytes"
	"context"
	"crypto/x509"
	"math"

	"github.com/tetratelabs/wazero"
	"github.com/tetratelabs/wazero/api"

	"github.com/external-secrets/external-secrets/runtime/template/v2/sprig"
)

// instantiateHostFunctions provides the key functions the guest imports (see
// sprig/keygen_wasip1.go). Their cost does not depend on guest input: key
// sizes and scrypt parameters are fixed, and inputs are validated here. They
// check the render's context before starting, so a loop of calls ends at most
// one call after the deadline. Calls block the instance, so each render slot
// runs at most one at a time.
func instantiateHostFunctions(ctx context.Context, rt wazero.Runtime) error {
	_, err := rt.NewHostModuleBuilder(sprig.HostModule).
		NewFunctionBuilder().WithFunc(generateRSAKey).Export("generate_rsa_key").
		NewFunctionBuilder().WithFunc(generateDSAKey).Export("generate_dsa_key").
		NewFunctionBuilder().WithFunc(deriveMasterKey).Export("derive_master_key").
		Instantiate(ctx)
	return err
}

func generateRSAKey(ctx context.Context, m api.Module, bits, buf, bufLen uint32) int32 {
	if ctx.Err() != nil {
		return int32(sprig.HostErrCanceled)
	}
	size := int(bits)
	if size != sprig.RSAKeySizes[0] && size != sprig.RSAKeySizes[1] {
		return int32(sprig.HostErrInvalidArgument)
	}
	key, err := sprig.NativeRSAKey(size)
	if err != nil {
		return int32(sprig.HostErrFailed)
	}
	return writeKey(m, x509.MarshalPKCS1PrivateKey(key), buf, bufLen)
}

func generateDSAKey(ctx context.Context, m api.Module, buf, bufLen uint32) int32 {
	if ctx.Err() != nil {
		return int32(sprig.HostErrCanceled)
	}
	key, err := sprig.NativeDSAKey()
	if err != nil {
		return int32(sprig.HostErrFailed)
	}
	der, err := sprig.MarshalDSAKey(key)
	if err != nil {
		return int32(sprig.HostErrFailed)
	}
	return writeKey(m, der, buf, bufLen)
}

func deriveMasterKey(ctx context.Context, m api.Module, password, passwordLen, salt, saltLen, out uint32) int32 {
	if ctx.Err() != nil {
		return int32(sprig.HostErrCanceled)
	}
	if passwordLen > sprig.MaxMasterKeyInput || saltLen > sprig.MaxMasterKeyInput {
		return int32(sprig.HostErrInvalidArgument)
	}
	p, ok := m.Memory().Read(password, passwordLen)
	if !ok {
		return int32(sprig.HostErrInvalidArgument)
	}
	s, ok := m.Memory().Read(salt, saltLen)
	if !ok {
		return int32(sprig.HostErrInvalidArgument)
	}
	// Copies: Read returns views of guest memory.
	key, err := sprig.NativeMasterKey(bytes.Clone(p), bytes.Clone(s))
	if err != nil {
		return int32(sprig.HostErrFailed)
	}
	return writeKey(m, key, out, sprig.MasterKeySize)
}

func writeKey(m api.Module, der []byte, buf, bufLen uint32) int32 {
	if uint64(len(der)) > uint64(bufLen) || len(der) > math.MaxInt32 {
		return int32(sprig.HostErrBufferTooSmall)
	}
	if !m.Memory().Write(buf, der) {
		return int32(sprig.HostErrInvalidArgument)
	}
	return int32(len(der)) //nolint:gosec // at most math.MaxInt32, checked above
}
