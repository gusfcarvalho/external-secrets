//go:build wasip1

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

package sprig

import (
	"crypto/dsa" //nolint:staticcheck // genPrivateKey "dsa" is part of the template API.
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"fmt"
	"unsafe"
)

// The imports below are the ABI with runtime/template/v2/sandbox (module
// HostModule). Each writes a DER key into buf[:bufLen] and returns its length,
// or a negative HostError.

//go:wasmimport eso_template generate_rsa_key
func hostGenerateRSAKey(bits uint32, buf unsafe.Pointer, bufLen uint32) int32

//go:wasmimport eso_template generate_dsa_key
func hostGenerateDSAKey(buf unsafe.Pointer, bufLen uint32) int32

// hostDeriveMasterKey writes MasterKeySize bytes into out and returns
// MasterKeySize, or a negative HostError.
//
//go:wasmimport eso_template derive_master_key
func hostDeriveMasterKey(password unsafe.Pointer, passwordLen uint32, salt unsafe.Pointer, saltLen uint32, out unsafe.Pointer) int32

const keyBufferSize = 16 << 10

func hostKey(call func(buf unsafe.Pointer, bufLen uint32) int32) ([]byte, error) {
	buf := make([]byte, keyBufferSize)
	n := call(unsafe.Pointer(&buf[0]), uint32(len(buf)))
	if n < 0 {
		return nil, fmt.Errorf("host key generation failed: %w", HostError(n))
	}
	if int(n) > len(buf) {
		return nil, errors.New("host key generation returned an invalid length")
	}
	return buf[:n], nil
}

func generateRSAKey(bits int) (*rsa.PrivateKey, error) {
	der, err := hostKey(func(buf unsafe.Pointer, bufLen uint32) int32 {
		return hostGenerateRSAKey(uint32(bits), buf, bufLen)
	})
	if err != nil {
		return nil, err
	}
	return x509.ParsePKCS1PrivateKey(der)
}

func generateDSAKey() (*dsa.PrivateKey, error) {
	der, err := hostKey(hostGenerateDSAKey)
	if err != nil {
		return nil, err
	}
	return ParseDSAKey(der)
}

func deriveMasterKey(password, salt []byte) ([]byte, error) {
	if len(password) > MaxMasterKeyInput || len(salt) > MaxMasterKeyInput {
		return nil, errors.New("password or user name too long")
	}
	out := make([]byte, MasterKeySize)
	n := hostDeriveMasterKey(unsafe.Pointer(unsafe.SliceData(password)), uint32(len(password)),
		unsafe.Pointer(unsafe.SliceData(salt)), uint32(len(salt)), unsafe.Pointer(&out[0]))
	if n < 0 {
		return nil, fmt.Errorf("host key derivation failed: %w", HostError(n))
	}
	if n != MasterKeySize {
		return nil, errors.New("host key derivation returned an invalid length")
	}
	return out, nil
}
