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

package manila

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/container-storage-interface/spec/lib/go/csi"
	"github.com/gophercloud/gophercloud/v2/openstack/sharedfilesystems/v2/shares"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"k8s.io/cloud-provider-openstack/pkg/csi/manila/clientcert"
	"k8s.io/cloud-provider-openstack/pkg/csi/manila/options"
)

func TestUsesClientCert(t *testing.T) {
	for _, tc := range []struct {
		proto, accessType string
		want              bool
	}{
		{"NFS", "cert", true},
		{"NFS", "", false}, // volumes that were created before the parameter existed
		{"NFS", "ip", false},
		{"CEPHFS", "cert", false},
	} {
		volCtx := map[string]string{"shareID": "s", "nfs-accessType": tc.accessType}
		if tc.accessType == "" {
			delete(volCtx, "nfs-accessType")
		}
		opts, err := options.NewNodeVolumeContext(volCtx)
		require.NoError(t, err)
		assert.Equal(t, tc.want, usesClientCert(tc.proto, opts), tc)
	}

	_, err := options.NewNodeVolumeContext(map[string]string{"shareID": "s", "nfs-accessType": "certificate"})
	assert.Error(t, err)
}

func TestAddClientCertMountOption(t *testing.T) {
	volCap := &csi.VolumeCapability{AccessType: &csi.VolumeCapability_Mount{
		Mount: &csi.VolumeCapability_MountVolume{MountFlags: []string{"nfsvers=4.2", "xprtsec=none", "hard"}},
	}}
	addClientCertMountOption(volCap)
	addClientCertMountOption(volCap)
	assert.Equal(t, []string{"nfsvers=4.2", "hard", "xprtsec=mtls"}, volCap.GetMount().MountFlags)

	addClientCertMountOption(&csi.VolumeCapability{})
}

func TestEnsureClientCertErrors(t *testing.T) {
	share := &shares.Share{ID: "s", ProjectID: "p1"}
	ns := &nodeServer{}
	assert.Equal(t, codes.FailedPrecondition, status.Code(ns.ensureClientCert(t.Context(), nil, share, nil)), "not set up")

	var err error
	ns.clientCerts, err = clientcert.New(t.TempDir())
	require.NoError(t, err)
	for _, right := range []shares.AccessRight{
		{ID: "r", AccessType: "ip", AccessTo: "URI:urn:openstack:project:p1"},
		{ID: "r", AccessType: "cert", AccessTo: "URI:urn:openstack:project:p2"},
	} {
		assert.ErrorContains(t, ns.ensureClientCert(t.Context(), nil, share, []shares.AccessRight{right}), "no access rule")
	}
}

func TestStartClientCertManager(t *testing.T) {
	m, err := (&Driver{}).startClientCertManager()
	require.NoError(t, err)
	assert.Nil(t, m)

	_, err = (&Driver{clientCertDir: t.TempDir()}).startClientCertManager()
	assert.Error(t, err, "renewal would be impossible")
}

func TestReadSecretsDir(t *testing.T) {
	dir := t.TempDir()
	_, err := readSecretsDir(dir)
	assert.Error(t, err)

	require.NoError(t, os.Mkdir(filepath.Join(dir, "..data"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "os-region"), []byte("r1"), 0o600))
	secrets, err := readSecretsDir(dir)
	require.NoError(t, err)
	assert.Equal(t, map[string]string{"os-region": "r1"}, secrets)
}
