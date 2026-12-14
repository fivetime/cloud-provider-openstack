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

package clientcert

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"math/big"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/gophercloud/gophercloud/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"k8s.io/cloud-provider-openstack/pkg/csi/manila/manilaclient"
)

const (
	identity = "urn:openstack:project:p1"
	lifetime = 90 * 24 * time.Hour
)

// fakeIssuer signs like Manila does: the subject comes from the rule.
type fakeIssuer struct {
	t        *testing.T
	now      func() time.Time
	identity string
	errs     map[string]error // by access rule
	foreign  bool             // sign another key than the one in the request
	noCA     bool
	calls    []string
}

func (f *fakeIssuer) IssueAccessCertificate(_ context.Context, accessID, csrPEM string) (*manilaclient.AccessCertificate, error) {
	f.calls = append(f.calls, accessID)
	if err := f.errs[accessID]; err != nil {
		return nil, err
	}

	block, _ := pem.Decode([]byte(csrPEM))
	require.NotNil(f.t, block)
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	require.NoError(f.t, err)
	require.NoError(f.t, csr.CheckSignature())

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(f.t, err)
	pub := csr.PublicKey
	if f.foreign {
		pub = caKey.Public()
	}
	uri, err := url.Parse(f.identity)
	require.NoError(f.t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(int64(len(f.calls))),
		NotBefore:    f.now(),
		NotAfter:     f.now().Add(lifetime),
		URIs:         []*url.URL{uri},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, caKey)
	require.NoError(f.t, err)

	ca := "server CA"
	if f.noCA {
		ca = ""
	}

	return &manilaclient.AccessCertificate{
		Certificate:    string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		CACertificates: ca,
	}, nil
}

func (f *fakeIssuer) new(context.Context) (Issuer, error) { return f, nil }

func setup(t *testing.T) (*Manager, *fakeIssuer, *time.Time) {
	now := time.Now().Truncate(time.Second)
	m, err := New(filepath.Join(t.TempDir(), "tls"))
	require.NoError(t, err)
	m.now = func() time.Time { return now }

	return m, &fakeIssuer{t: t, now: m.now, identity: identity, errs: map[string]error{}}, &now
}

func (m *Manager) read(t *testing.T, name string) string {
	data, err := os.ReadFile(filepath.Join(m.dir, name))
	require.NoError(t, err)
	return string(data)
}

func TestEnsureIssuesOnce(t *testing.T) {
	m, issuer, _ := setup(t)

	require.NoError(t, m.Ensure(t.Context(), issuer, identity, "r1"))
	cert := m.read(t, certFile)
	require.NoError(t, m.Ensure(t.Context(), issuer, identity, "r1"))
	require.NoError(t, m.Ensure(t.Context(), issuer, identity, "r2"))

	assert.Equal(t, []string{"r1"}, issuer.calls)
	assert.Equal(t, cert, m.read(t, certFile))
	assert.Equal(t, "server CA", m.read(t, caFile))
	st, err := m.readState()
	require.NoError(t, err)
	assert.Equal(t, &state{Identity: identity, AccessIDs: []string{"r1", "r2"}}, st)

	entries, err := os.ReadDir(m.dir)
	require.NoError(t, err)
	assert.Len(t, entries, 4, "no temporary files are left")
	modes := map[string]os.FileMode{keyFile: 0o600, stateFile: 0o600, certFile: 0o644, caFile: 0o644}
	for _, e := range entries {
		info, err := e.Info()
		require.NoError(t, err)
		assert.Equal(t, modes[e.Name()], info.Mode().Perm(), e.Name())
	}
}

func TestEnsureRefusesAnotherIdentity(t *testing.T) {
	m, issuer, _ := setup(t)
	require.NoError(t, m.Ensure(t.Context(), issuer, identity, "r1"))
	cert := m.read(t, certFile)

	assert.ErrorContains(t, m.Ensure(t.Context(), issuer, "urn:openstack:project:p2", "r9"), "already uses")
	assert.Equal(t, cert, m.read(t, certFile))
}

func TestBadCertificatesAreNotInstalled(t *testing.T) {
	for name, breakIt := range map[string]func(*fakeIssuer){
		"another key":      func(f *fakeIssuer) { f.foreign = true },
		"another identity": func(f *fakeIssuer) { f.identity = "urn:openstack:project:p2" },
		"expired":          func(f *fakeIssuer) { f.now = func() time.Time { return time.Now().Add(-2 * lifetime) } },
		"no server CA":     func(f *fakeIssuer) { f.noCA = true },
	} {
		t.Run(name, func(t *testing.T) {
			m, issuer, _ := setup(t)
			breakIt(issuer)
			assert.Error(t, m.Ensure(t.Context(), issuer, identity, "r1"))
			assert.NoFileExists(t, filepath.Join(m.dir, certFile))
		})
	}
}

func TestRenewWhenAThirdOfTheLifetimeHasPassed(t *testing.T) {
	m, issuer, now := setup(t)

	require.NoError(t, m.Renew(t.Context(), issuer.new), "a node without NFS shares")
	assert.Empty(t, issuer.calls)

	require.NoError(t, m.Ensure(t.Context(), issuer, identity, "r1"))
	cert, key := m.read(t, certFile), m.read(t, keyFile)

	*now = now.Add(29 * 24 * time.Hour)
	require.NoError(t, m.Renew(t.Context(), issuer.new))
	assert.Equal(t, cert, m.read(t, certFile))

	*now = now.Add(2 * 24 * time.Hour)
	require.NoError(t, m.Renew(t.Context(), issuer.new))
	assert.NotEqual(t, cert, m.read(t, certFile))
	assert.Equal(t, key, m.read(t, keyFile), "the key is kept")
}

func TestRenewSkipsRulesOfDeletedShares(t *testing.T) {
	m, issuer, now := setup(t)
	for _, r := range []string{"r1", "r2", "r3"} {
		require.NoError(t, m.Ensure(t.Context(), issuer, identity, r))
	}
	cert := m.read(t, certFile)
	*now = now.Add(31 * 24 * time.Hour)

	// Not found everywhere: nothing is forgotten, the endpoint may be broken.
	notFound := gophercloud.ErrUnexpectedResponseCode{Actual: 404}
	issuer.errs = map[string]error{"r1": notFound, "r2": notFound, "r3": notFound}
	require.NoError(t, m.Renew(t.Context(), issuer.new))
	st, err := m.readState()
	require.NoError(t, err)
	assert.Equal(t, []string{"r1", "r2", "r3"}, st.AccessIDs)

	issuer.errs = map[string]error{"r3": notFound}
	require.NoError(t, m.Renew(t.Context(), issuer.new))
	assert.NotEqual(t, cert, m.read(t, certFile))
	st, err = m.readState()
	require.NoError(t, err)
	assert.Equal(t, []string{"r1", "r2"}, st.AccessIDs)
}

func TestFailedRenewal(t *testing.T) {
	m, issuer, now := setup(t)
	require.NoError(t, m.Ensure(t.Context(), issuer, identity, "r1"))
	cert := m.read(t, certFile)
	issuer.errs["r1"] = errors.New("boom")

	*now = now.Add(31 * 24 * time.Hour)
	assert.ErrorContains(t, m.Renew(t.Context(), issuer.new), "boom")
	assert.NoError(t, m.Ensure(t.Context(), issuer, identity, "r1"), "the certificate is still good for new mounts")
	assert.Equal(t, cert, m.read(t, certFile))

	*now = now.Add(60 * 24 * time.Hour)
	assert.ErrorContains(t, m.Ensure(t.Context(), issuer, identity, "r1"), "boom")
}

func TestRenewAfterARestartOfThePlugin(t *testing.T) {
	m, issuer, now := setup(t)
	require.NoError(t, m.Ensure(t.Context(), issuer, identity, "r1"))
	cert := m.read(t, certFile)

	*now = now.Add(31 * 24 * time.Hour)
	restarted, err := New(m.dir)
	require.NoError(t, err)
	restarted.now = m.now
	require.NoError(t, restarted.Renew(t.Context(), issuer.new))
	assert.NotEqual(t, cert, m.read(t, certFile))
}
