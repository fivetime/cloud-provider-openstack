/*
Copyright 2026 The Kubernetes Authors.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package manilaclient

import (
	"context"
	"net/http"

	"github.com/gophercloud/gophercloud/v2"
)

// accessCertificateMicroversion is the first one that can sign certificates
// for access rules of type "cert".
const accessCertificateMicroversion = "2.100"

// AccessCertificate is a TLS client certificate for a share access rule.
type AccessCertificate struct {
	AccessID       string `json:"access_id"`
	AccessTo       string `json:"access_to"`
	Certificate    string `json:"certificate"`
	CACertificates string `json:"ca_certificates"`
	SerialNumber   string `json:"serial_number"`
	ExpiresAt      string `json:"expires_at"`
}

// IssueAccessCertificate has Manila sign a certificate for the key in csr. Who
// the certificate is for is decided by the access rule, not by the request.
func (c Client) IssueAccessCertificate(ctx context.Context, accessID, csr string) (*AccessCertificate, error) {
	v := c.GetMicroversion()
	c.SetMicroversion(accessCertificateMicroversion)
	defer c.SetMicroversion(v)

	var res gophercloud.Result
	resp, err := c.c.Post(ctx, c.c.ServiceURL("share-access-rules", accessID, "action"),
		map[string]any{"issue_certificate": map[string]string{"csr": csr}}, &res.Body,
		&gophercloud.RequestOpts{OkCodes: []int{http.StatusOK}})
	_, res.Header, res.Err = gophercloud.ParseResponse(resp, err)

	var s struct {
		Certificate *AccessCertificate `json:"certificate"`
	}
	if err := res.ExtractInto(&s); err != nil {
		return nil, err
	}

	return s.Certificate, nil
}
