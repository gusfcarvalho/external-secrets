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
	"crypto/rand"
	"crypto/rsa"
	"encoding/asn1"
	"errors"

	"golang.org/x/crypto/scrypt"
)

// RSA and DSA key generation is big-number arithmetic, which is 30 to 90 times
// slower in the WebAssembly sandbox than natively: genPrivateKey "rsa" took 11 s
// to over 30 s. Inside the sandbox these two run on the host instead (see
// keygen_wasip1.go and runtime/template/v2/sandbox); their cost does not depend
// on template input, because the key sizes are fixed.
//
// derivePassword's scrypt runs on the host too: it needs 32 MiB whatever its
// input, which would set the sandbox's memory, and takes 75 ms natively
// against 820 ms in the sandbox. Its parameters are fixed and its inputs
// bounded by MaxMasterKeyInput, so its cost does not depend on template input.

// MasterKeySize is the length of the key deriveMasterKey returns.
const MasterKeySize = 64

// MaxMasterKeyInput bounds the password and the salt of deriveMasterKey, so
// hashing them costs little next to scrypt itself.
const MaxMasterKeyInput = 64 << 10

// NativeMasterKey derives derivePassword's master key in this process.
func NativeMasterKey(password, salt []byte) ([]byte, error) {
	if len(password) > MaxMasterKeyInput || len(salt) > MaxMasterKeyInput {
		return nil, errors.New("password or user name too long")
	}
	return scrypt.Key(password, salt, 32768, 8, 2, MasterKeySize)
}

// RSAKeySizes are the RSA key sizes the template functions generate.
var RSAKeySizes = []int{2048, 4096}

// NativeRSAKey generates an RSA key in this process.
func NativeRSAKey(bits int) (*rsa.PrivateKey, error) {
	if bits != RSAKeySizes[0] && bits != RSAKeySizes[1] {
		return nil, errors.New("unsupported RSA key size")
	}
	return rsa.GenerateKey(rand.Reader, bits)
}

// NativeDSAKey generates a DSA key (L2048N256) in this process.
func NativeDSAKey() (*dsa.PrivateKey, error) {
	key := new(dsa.PrivateKey)
	if err := dsa.GenerateParameters(&key.Parameters, rand.Reader, dsa.L2048N256); err != nil {
		return nil, err
	}
	if err := dsa.GenerateKey(key, rand.Reader); err != nil {
		return nil, err
	}
	return key, nil
}

// MarshalDSAKey encodes a DSA key the way genPrivateKey "dsa" does.
func MarshalDSAKey(k *dsa.PrivateKey) ([]byte, error) {
	return asn1.Marshal(DSAKeyFormat{P: k.P, Q: k.Q, G: k.G, Y: k.Y, X: k.X})
}

// ParseDSAKey decodes a key encoded by MarshalDSAKey.
func ParseDSAKey(der []byte) (*dsa.PrivateKey, error) {
	var f DSAKeyFormat
	rest, err := asn1.Unmarshal(der, &f)
	if err != nil {
		return nil, err
	}
	if len(rest) != 0 {
		return nil, errors.New("trailing data after DSA key")
	}
	return &dsa.PrivateKey{PublicKey: dsa.PublicKey{Parameters: dsa.Parameters{P: f.P, Q: f.Q, G: f.G}, Y: f.Y}, X: f.X}, nil
}
