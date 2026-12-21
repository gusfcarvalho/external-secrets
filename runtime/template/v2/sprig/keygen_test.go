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
	"strings"
	"testing"
)

// derivePasswordVectors were produced by derivePassword before its scrypt
// moved behind deriveMasterKey; the first is the Master Password algorithm's
// published example.
var derivePasswordVectors = []struct {
	counter                   uint32
	typ, password, user, site string
	want                      string
}{
	{1, "long", "password", "user", "example.com", "ZedaFaxcZaso9*"},
	{1, "maximum", "pässwörd", "", "ünïcode.example", "Q2%IkODoHS@5klnpQGlX"},
	{1, "pin", "", "user", "", "3319"},
	{7, "basic", "password", "user", "example.com", "ezn91skj"},
}

func TestDerivePasswordIsUnchanged(t *testing.T) {
	for _, v := range derivePasswordVectors {
		if got := derivePassword(v.counter, v.typ, v.password, v.user, v.site); got != v.want {
			t.Errorf("derivePassword(%d, %q, %q, %q, %q) = %q, want %q", v.counter, v.typ, v.password, v.user, v.site, got, v.want)
		}
	}
}

func TestMasterKeyInputIsBounded(t *testing.T) {
	long := []byte(strings.Repeat("x", MaxMasterKeyInput+1))
	if _, err := NativeMasterKey(long, nil); err == nil {
		t.Error("NativeMasterKey accepted a password over MaxMasterKeyInput")
	}
	if _, err := NativeMasterKey(nil, long); err == nil {
		t.Error("NativeMasterKey accepted a salt over MaxMasterKeyInput")
	}
}
