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
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/container-storage-interface/spec/lib/go/csi"
	"github.com/gophercloud/gophercloud/v2/openstack/sharedfilesystems/v2/shares"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"k8s.io/cloud-provider-openstack/pkg/csi/manila/clientcert"
	"k8s.io/cloud-provider-openstack/pkg/csi/manila/manilaclient"
	"k8s.io/cloud-provider-openstack/pkg/csi/manila/options"
	"k8s.io/cloud-provider-openstack/pkg/csi/manila/shareadapters"
)

// startClientCertManager returns nil if the plugin is not set up for client
// certificates.
func (d *Driver) startClientCertManager() (*clientcert.Manager, error) {
	if d.clientCertDir == "" {
		return nil, nil
	}
	if d.clientCertSecretsDir == "" {
		// Without it the certificate would expire some day while in use.
		return nil, errors.New("a client certificate directory needs a directory with the secrets to renew the certificate")
	}

	m, err := clientcert.New(d.clientCertDir)
	if err != nil {
		return nil, err
	}

	go m.Run(context.Background(), d.newClientCertIssuer)

	return m, nil
}

// newClientCertIssuer authenticates with the mounted secret. It is read every
// time, as it may have been changed.
func (d *Driver) newClientCertIssuer(ctx context.Context) (clientcert.Issuer, error) {
	secrets, err := readSecretsDir(d.clientCertSecretsDir)
	if err != nil {
		return nil, err
	}
	osOpts, err := options.NewOpenstackOptions(secrets)
	if err != nil {
		return nil, fmt.Errorf("invalid OpenStack secrets in %s: %v", d.clientCertSecretsDir, err)
	}

	return d.manilaClientBuilder.New(ctx, osOpts)
}

func readSecretsDir(dir string) (map[string]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}

	secrets := make(map[string]string)
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".") {
			continue // the links that kubelet uses for updates
		}
		data, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			return nil, err
		}
		secrets[e.Name()] = string(data)
	}
	if len(secrets) == 0 {
		return nil, fmt.Errorf("no OpenStack secrets in %s", dir)
	}

	return secrets, nil
}

func usesClientCert(shareProto string, shareOpts *options.NodeVolumeContext) bool {
	return strings.EqualFold(shareProto, "NFS") && shareOpts.NFSAccessType == shareadapters.NFSAccessTypeCert
}

// ensureClientCert gets the certificate that the access rule of the share asks
// for, unless the node already has it.
func (ns *nodeServer) ensureClientCert(ctx context.Context, manilaClient manilaclient.Interface, share *shares.Share, accessRights []shares.AccessRight) error {
	if ns.clientCerts == nil {
		return status.Error(codes.FailedPrecondition, "the share admits clients by certificate, but the node plugin runs without --client-cert-dir")
	}

	accessTo := shareadapters.NFSCertAccessTo(share)
	i := slices.IndexFunc(accessRights, func(r shares.AccessRight) bool {
		return r.AccessType == shareadapters.NFSAccessTypeCert && r.AccessTo == accessTo
	})
	if i < 0 {
		return status.Errorf(codes.FailedPrecondition, "share %s has no access rule of type %s for %s", share.ID, shareadapters.NFSAccessTypeCert, accessTo)
	}

	if err := ns.clientCerts.Ensure(ctx, manilaClient, shareadapters.NFSCertIdentity(share), accessRights[i].ID); err != nil {
		return status.Errorf(codes.Internal, "no client certificate for share %s: %v", share.ID, err)
	}

	return nil
}

// addClientCertMountOption overrides any other xprtsec option: the server
// refuses clients that present no certificate.
func addClientCertMountOption(volCap *csi.VolumeCapability) {
	mount := volCap.GetMount()
	if mount == nil {
		return
	}

	mount.MountFlags = append(slices.DeleteFunc(mount.MountFlags, func(f string) bool {
		return strings.HasPrefix(f, "xprtsec=")
	}), shareadapters.NFSClientCertMountOption)
}
