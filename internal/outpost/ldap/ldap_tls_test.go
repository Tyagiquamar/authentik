package ldap

import (
	"crypto/tls"
	"testing"

	log "github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
)

func tlsTestServer(providers ...*ProviderInstance) *LDAPServer {
	return &LDAPServer{
		log:         log.WithField("logger", "authentik.outpost.ldap.test"),
		defaultCert: &tls.Certificate{},
		providers:   providers,
	}
}

func TestGetCertificatesMatchesTLSServerName(t *testing.T) {
	certA := &tls.Certificate{}
	certB := &tls.Certificate{}
	serverNameA := "ldap-a.example.com"
	serverNameB := "ldap-b.example.com"
	ls := tlsTestServer(
		&ProviderInstance{
			tlsServerName: &serverNameB,
			cert:          certB,
			certUUID:      "uuid-b",
		},
		&ProviderInstance{
			tlsServerName: &serverNameA,
			cert:          certA,
			certUUID:      "uuid-a",
		},
	)

	cert, err := ls.getCertificates(&tls.ClientHelloInfo{ServerName: serverNameA})
	assert.NoError(t, err)
	assert.Same(t, certA, cert)

	cert, err = ls.getCertificates(&tls.ClientHelloInfo{ServerName: serverNameB})
	assert.NoError(t, err)
	assert.Same(t, certB, cert)
}

func TestGetCertificatesUnknownServerNameFallsBack(t *testing.T) {
	certA := &tls.Certificate{}
	serverNameA := "ldap-a.example.com"
	ls := tlsTestServer(
		&ProviderInstance{
			tlsServerName: &serverNameA,
			cert:          certA,
			certUUID:      "uuid-a",
		},
		&ProviderInstance{
			cert:     &tls.Certificate{},
			certUUID: "uuid-b",
		},
	)

	cert, err := ls.getCertificates(&tls.ClientHelloInfo{ServerName: "unknown.example.com"})
	assert.NoError(t, err)
	assert.Same(t, ls.defaultCert, cert)
}

func TestGetCertificatesMatchingServerNameWithoutCert(t *testing.T) {
	serverNameA := "ldap-a.example.com"
	ls := tlsTestServer(
		&ProviderInstance{
			tlsServerName: &serverNameA,
			cert:          nil,
			certUUID:      "uuid-b",
		},
		&ProviderInstance{
			tlsServerName: &serverNameA,
			cert:          &tls.Certificate{},
			certUUID:      "uuid-a",
		},
	)

	cert, err := ls.getCertificates(&tls.ClientHelloInfo{ServerName: serverNameA})
	assert.NoError(t, err)
	assert.Same(t, ls.defaultCert, cert)
}

func TestGetCertificatesIdenticalCerts(t *testing.T) {
	sharedCert := &tls.Certificate{}
	serverName := "ldap.example.com"
	ls := tlsTestServer(
		&ProviderInstance{
			tlsServerName: &serverName,
			cert:          sharedCert,
			certUUID:      "uuid-shared",
		},
		&ProviderInstance{
			cert:     sharedCert,
			certUUID: "uuid-shared",
		},
	)

	cert, err := ls.getCertificates(&tls.ClientHelloInfo{ServerName: "other.example.com"})
	assert.NoError(t, err)
	assert.Same(t, sharedCert, cert)
}
