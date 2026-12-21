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

// Package funcs holds the template function map and executes parsed templates.
// It runs inside the template sandbox (see runtime/template/v2/sandbox), so it
// must not import anything that needs the host. It must not import Kubernetes
// packages either: they would grow the guest module and the memory its runtime
// needs before rendering, thus reducing the memory left in the sandbox's
// allocation for templates.
package funcs

import (
	"bytes"
	"fmt"
	"maps"
	tpl "text/template"

	"github.com/external-secrets/external-secrets/runtime/template/v2/sprig"
)

var tplFuncs = tpl.FuncMap{
	"pkcs12key":      pkcs12key,
	"pkcs12keyPass":  pkcs12keyPass,
	"pkcs12cert":     pkcs12cert,
	"pkcs12certPass": pkcs12certPass,

	"pemToPkcs12":               pemToPkcs12,
	"pemToPkcs12Pass":           pemToPkcs12Pass,
	"fullPemToPkcs12":           fullPemToPkcs12,
	"fullPemToPkcs12Pass":       fullPemToPkcs12Pass,
	"pemTruststoreToPKCS12":     pemTruststoreToPKCS12,
	"pemTruststoreToPKCS12Pass": pemTruststoreToPKCS12Pass,

	"filterPEM":       filterPEM,
	"filterCertChain": filterCertChain,
	"certSANs":        certSANs,

	"jwkPublicKeyPem":  jwkPublicKeyPem,
	"jwkPrivateKeyPem": jwkPrivateKeyPem,

	"toYaml":   toYAML,
	"fromYaml": fromYAML,

	"rsaDecrypt": rsaDecrypt,
}

const (
	errParsePrivKey = "unable to parse private key type"

	pemTypeCertificate = "CERTIFICATE"
	pemTypeKey         = "PRIVATE KEY"
)

func init() {
	maps.Copy(tplFuncs, sprig.TxtFuncMap())
}

// FuncMap returns the template function map.
func FuncMap() tpl.FuncMap {
	return tplFuncs
}

// Execute renders t into a bounded buffer. The limit is per rendered value,
// not per Secret; Kubernetes may impose a lower limit on the complete object.
func Execute(t *tpl.Template, data any) ([]byte, error) {
	buf := &limitedBuffer{}
	if err := t.Execute(buf, data); err != nil {
		return nil, err
	}
	return buf.data.Bytes(), nil
}

type limitedBuffer struct{ data bytes.Buffer }

func (b *limitedBuffer) Write(p []byte) (int, error) {
	if len(p) > sprig.MaxGeneratedBytes-b.data.Len() {
		return 0, fmt.Errorf("template output exceeds %d bytes", sprig.MaxGeneratedBytes)
	}
	return b.data.Write(p)
}
