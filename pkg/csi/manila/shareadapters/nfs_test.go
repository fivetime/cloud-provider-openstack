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

package shareadapters

import (
	"context"
	"testing"

	"github.com/gophercloud/gophercloud/v2/openstack/sharedfilesystems/v2/shares"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"k8s.io/cloud-provider-openstack/pkg/csi/manila/options"
)

// grantingManilaClient remembers the rules that it is asked for.
type grantingManilaClient struct {
	mockManilaClient
	rights []shares.AccessRight
	grants int
}

func (c *grantingManilaClient) GetAccessRights(_ context.Context, _ string) ([]shares.AccessRight, error) {
	return c.rights, nil
}

func (c *grantingManilaClient) GrantAccess(_ context.Context, _ string, opts shares.GrantAccessOptsBuilder) (*shares.AccessRight, error) {
	c.grants++
	o := opts.(shares.GrantAccessOpts)
	r := shares.AccessRight{ID: "new", AccessType: o.AccessType, AccessTo: o.AccessTo, AccessLevel: o.AccessLevel, State: accessRuleStateActive}
	c.rights = append(c.rights, r)
	return &r, nil
}

func TestNFSGrantAccess(t *testing.T) {
	const project = "URI:urn:openstack:project:p1"
	for _, tc := range []struct {
		name, accessType, wantTo string
	}{
		{"by address", "ip", "0.0.0.0/0"},
		{"by certificate", "cert", project},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client := &grantingManilaClient{rights: []shares.AccessRight{
				// the same value with the other type is another rule
				{ID: "other", AccessType: map[string]string{"ip": "cert", "cert": "ip"}[tc.accessType], AccessTo: tc.wantTo, AccessLevel: "rw"},
			}}
			opts, err := options.NewControllerVolumeContext(map[string]string{"protocol": "NFS", "nfs-accessType": tc.accessType})
			require.NoError(t, err)
			args := &GrantAccessArgs{ManilaClient: client, Share: &shares.Share{ID: "s", ProjectID: "p1"}, Options: opts}

			for range 2 { // the second call has to find the rule
				_, err = NFS{}.GetOrGrantAccesses(t.Context(), args)
				require.NoError(t, err)
			}
			assert.Equal(t, 1, client.grants)
			assert.Equal(t, shares.AccessRight{ID: "new", AccessType: tc.accessType, AccessTo: tc.wantTo, AccessLevel: "rw", State: accessRuleStateActive}, client.rights[1])
		})
	}
}
