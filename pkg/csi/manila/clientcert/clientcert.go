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

// Package clientcert keeps the TLS client certificate that a node presents to
// NFS servers which admit clients by certificate (RPC-with-TLS, xprtsec=mtls).
//
// The private key is generated on the node and never leaves it. Manila signs
// the certificate for an access rule of type "cert", and tlshd, which performs
// the handshakes for the kernel, reads the files from the same directory.
package clientcert

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"k8s.io/cloud-provider-openstack/pkg/csi/manila/manilaclient"
	clouderrors "k8s.io/cloud-provider-openstack/pkg/util/errors"
	"k8s.io/klog/v2"
)

const (
	keyFile   = "key.pem"
	certFile  = "cert.pem"
	caFile    = "ca.pem"
	stateFile = "access-rules.json"

	renewInterval = time.Hour
	renewTimeout  = 5 * time.Minute
)

// ErrNoServerCA is returned when Manila does not say who signs the
// certificates of the NFS servers. Without it tlshd can verify no server.
var ErrNoServerCA = errors.New("manila returned no CA certificates of the NFS servers")

// Issuer signs certificates. It is implemented by the Manila client.
type Issuer interface {
	IssueAccessCertificate(ctx context.Context, accessID, csr string) (*manilaclient.AccessCertificate, error)
}

// Manager owns the key, the certificate and the CA certificates in dir.
// A node has one certificate, because tlshd presents a single one.
type Manager struct {
	dir string
	now func() time.Time
	mtx sync.Mutex
}

// state is what renewal needs to know after a restart of the plugin.
type state struct {
	// Identity is the URI in the certificate, as in the access rules.
	Identity string `json:"identity"`
	// AccessIDs are the access rules that volumes of this node used.
	// Any of them can be used to renew the certificate.
	AccessIDs []string `json:"accessIDs"`
}

// New returns a manager of the files in dir, which is created if needed.
func New(dir string) (*Manager, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("failed to create the client certificate directory: %v", err)
	}

	return &Manager{dir: dir, now: time.Now}, nil
}

// Ensure makes sure that the node holds a certificate for identity before a
// volume that uses the access rule accessID is mounted.
func (m *Manager) Ensure(ctx context.Context, issuer Issuer, identity, accessID string) error {
	m.mtx.Lock()
	defer m.mtx.Unlock()

	st, err := m.readState()
	if err != nil {
		return err
	}

	if st.Identity != "" && st.Identity != identity {
		// The certificate in use belongs to volumes that may be mounted now.
		return fmt.Errorf("this node already uses a client certificate for %s, it cannot use another one for %s", st.Identity, identity)
	}

	if !slices.Contains(st.AccessIDs, accessID) {
		st.Identity = identity
		st.AccessIDs = append(st.AccessIDs, accessID)
		if err := m.writeState(st); err != nil {
			return err
		}
	}

	cert, err := m.currentCertificate(identity)
	if err == nil && !m.needsRenewal(cert) {
		return nil
	}

	issueErr := m.issue(ctx, issuer, identity, accessID)
	if issueErr != nil && err == nil && m.now().Before(cert.NotAfter) {
		klog.Errorf("Failed to renew the NFS client certificate, the current one expires at %s: %v", cert.NotAfter, issueErr)
		return nil
	}

	return issueErr
}

// Renew replaces the certificate if it is due. It does nothing on a node that
// has not used one yet.
func (m *Manager) Renew(ctx context.Context, newIssuer func(context.Context) (Issuer, error)) error {
	m.mtx.Lock()
	defer m.mtx.Unlock()

	st, err := m.readState()
	if err != nil {
		return err
	}
	if len(st.AccessIDs) == 0 {
		return nil
	}

	cert, err := m.currentCertificate(st.Identity)
	if err == nil && !m.needsRenewal(cert) {
		return nil
	}

	issuer, err := newIssuer(ctx)
	if err != nil {
		return err
	}

	var (
		errs []error
		gone []string
	)
	// The most recently used rule is the least likely to be gone.
	for _, accessID := range slices.Backward(st.AccessIDs) {
		err := m.issue(ctx, issuer, st.Identity, accessID)
		if err == nil {
			if len(gone) == 0 {
				return nil
			}
			// Forget the rules of deleted shares. This waits for a success,
			// so that a broken API endpoint cannot make the node forget all.
			st.AccessIDs = slices.DeleteFunc(st.AccessIDs, func(id string) bool { return slices.Contains(gone, id) })
			return m.writeState(st)
		}

		if clouderrors.IsNotFound(errors.Unwrap(err)) {
			gone = append(gone, accessID)
		}
		errs = append(errs, fmt.Errorf("access rule %s: %w", accessID, err))
	}

	if len(gone) == len(st.AccessIDs) {
		klog.Warningf("The NFS client certificate is not renewed (%s): none of the shares that this node used exists anymore", m.describeExpiry())
		return nil
	}

	return errors.Join(errs...)
}

// Run renews the certificate until ctx is done.
func (m *Manager) Run(ctx context.Context, newIssuer func(context.Context) (Issuer, error)) {
	for {
		renewCtx, cancel := context.WithTimeout(ctx, renewTimeout)
		err := m.Renew(renewCtx, newIssuer)
		cancel()
		if err != nil {
			klog.Errorf("Failed to renew the NFS client certificate (%s), trying again in %s: %v", m.describeExpiry(), renewInterval, err)
		}

		select {
		case <-ctx.Done():
			return
		case <-time.After(renewInterval):
		}
	}
}

func (m *Manager) describeExpiry() string {
	cert, err := m.readCertificate()
	if err != nil {
		return "there is no usable certificate"
	}

	return fmt.Sprintf("it expires at %s", cert.NotAfter.Format(time.RFC3339))
}

// needsRenewal reports whether a third of the lifetime has passed. A server
// that restarts refuses an expired certificate, and a mount that was refused
// does not recover, so there has to be ample time for retries.
func (m *Manager) needsRenewal(cert *x509.Certificate) bool {
	lifetime := cert.NotAfter.Sub(cert.NotBefore)
	return m.now().After(cert.NotBefore.Add(lifetime / 3))
}

func (m *Manager) issue(ctx context.Context, issuer Issuer, identity, accessID string) error {
	key, err := m.ensureKey()
	if err != nil {
		return err
	}

	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
	if err != nil {
		return fmt.Errorf("failed to create a certificate signing request: %v", err)
	}

	issued, err := issuer.IssueAccessCertificate(ctx, accessID, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csr})))
	if err != nil {
		return fmt.Errorf("failed to get a client certificate: %w", err)
	}

	// Check before replacing: tlshd presents whatever is in the file.
	cert, err := parseCertificate([]byte(issued.Certificate))
	if err != nil {
		return err
	}
	if err := checkCertificate(cert, key, identity); err != nil {
		return err
	}
	if !m.now().Before(cert.NotAfter) {
		return fmt.Errorf("manila returned a certificate that expired at %s", cert.NotAfter)
	}
	if issued.CACertificates == "" {
		return ErrNoServerCA
	}

	if err := m.writeFile(caFile, []byte(issued.CACertificates), 0644); err != nil {
		return err
	}
	if err := m.writeFile(certFile, []byte(issued.Certificate), 0644); err != nil {
		return err
	}

	klog.Infof("Got the NFS client certificate %s for %s, it expires at %s", issued.SerialNumber, identity, cert.NotAfter.Format(time.RFC3339))

	return nil
}

// currentCertificate returns the certificate on disk if it can be used.
func (m *Manager) currentCertificate(identity string) (*x509.Certificate, error) {
	key, err := m.readKey()
	if err != nil {
		return nil, err
	}
	cert, err := m.readCertificate()
	if err != nil {
		return nil, err
	}
	if _, err := os.Stat(filepath.Join(m.dir, caFile)); err != nil {
		return nil, err
	}

	return cert, checkCertificate(cert, key, identity)
}

func checkCertificate(cert *x509.Certificate, key *ecdsa.PrivateKey, identity string) error {
	if !key.PublicKey.Equal(cert.PublicKey) {
		return errors.New("the client certificate does not belong to the key of this node")
	}
	if len(cert.URIs) != 1 || cert.URIs[0].String() != identity {
		return fmt.Errorf("the client certificate is for %v, not for %s", cert.URIs, identity)
	}

	return nil
}

func parseCertificate(data []byte) (*x509.Certificate, error) {
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, errors.New("no certificate in PEM found")
	}

	return x509.ParseCertificate(block.Bytes)
}

func (m *Manager) readCertificate() (*x509.Certificate, error) {
	data, err := os.ReadFile(filepath.Join(m.dir, certFile))
	if err != nil {
		return nil, err
	}

	return parseCertificate(data)
}

func (m *Manager) readKey() (*ecdsa.PrivateKey, error) {
	data, err := os.ReadFile(filepath.Join(m.dir, keyFile))
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, errors.New("no private key in PEM found")
	}

	return x509.ParseECPrivateKey(block.Bytes)
}

// ensureKey keeps the key for the life of the node. Replacing the key and the
// certificate together would let a handshake see a pair that does not match.
func (m *Manager) ensureKey() (*ecdsa.PrivateKey, error) {
	key, err := m.readKey()
	if err == nil {
		return key, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		klog.Warningf("Replacing the unusable private key of the NFS client certificate: %v", err)
	}

	key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("failed to generate a private key: %v", err)
	}
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, fmt.Errorf("failed to encode the private key: %v", err)
	}

	return key, m.writeFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}), 0600)
}

func (m *Manager) readState() (*state, error) {
	st := &state{}
	data, err := os.ReadFile(filepath.Join(m.dir, stateFile))
	if errors.Is(err, os.ErrNotExist) {
		return st, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(data, st); err != nil {
		return nil, fmt.Errorf("failed to read %s: %v", stateFile, err)
	}

	return st, nil
}

func (m *Manager) writeState(st *state) error {
	data, err := json.Marshal(st)
	if err != nil {
		return err
	}

	return m.writeFile(stateFile, data, 0600)
}

// writeFile replaces a file in one step, tlshd may read it at any time. tlshd
// warns at every handshake if a certificate isn't 0644 or the key isn't 0600.
func (m *Manager) writeFile(name string, data []byte, mode os.FileMode) error {
	tmp, err := os.CreateTemp(m.dir, "."+name+".*") // created with mode 0600
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())

	_, err = tmp.Write(data)
	if err == nil {
		err = tmp.Chmod(mode)
	}
	if err == nil {
		err = tmp.Sync()
	}
	if closeErr := tmp.Close(); err == nil {
		err = closeErr
	}
	if err == nil {
		err = os.Rename(tmp.Name(), filepath.Join(m.dir, name))
	}
	if err != nil {
		return fmt.Errorf("failed to write %s: %v", name, err)
	}

	return nil
}
