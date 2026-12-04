/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package osnadmin

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net/http"
	"time"

	"github.com/hyperledger/fabric-chaincode-go/v2/pkg/pqtls"
	"github.com/hyperledger/fabric-lib-go/common/flogging"
	"github.com/hyperledger/fabric/internal/pkg/pqtransport"
)

var tlsLogger = flogging.MustGetLogger("osnadmin.tls")

func httpClient(req *http.Request, caCertPool *x509.CertPool, tlsClientCert tls.Certificate, timeShift time.Duration) (*http.Client, error) {
	strict, err := pqtls.RequiredByEnvironment()
	if err != nil {
		return nil, err
	}
	tlsConfig := &tls.Config{
		RootCAs:      caCertPool,
		Certificates: []tls.Certificate{tlsClientCert},
	}

	transport := &http.Transport{TLSClientConfig: tlsConfig}
	client := &http.Client{Transport: transport}
	if strict {
		if req.URL.Scheme != "https" || req.URL.User != nil || pqtransport.ValidateServiceAddress(req.URL.Host) != nil {
			return nil, errors.New("strict osnadmin requires a valid HTTPS host and port")
		}
		if timeShift != 0 {
			return nil, errors.New("strict osnadmin rejects TLS handshake time shifts")
		}
		if err := pqtls.CheckLocalCertificate(&tlsClientCert, x509.ExtKeyUsageClientAuth); err != nil {
			return nil, err
		}
		tlsConfig.ServerName = req.URL.Hostname()
		tlsConfig.VerifyConnection = func(state tls.ConnectionState) error {
			tlsLogger.Debugf("Verified admin HTTPS server address=%s server_leaf=%x client_leaf=%x version=%#x group=%v resumed=%t",
				req.URL.Host, sha256.Sum256(state.VerifiedChains[0][0].Raw), sha256.Sum256(tlsClientCert.Certificate[0]),
				state.Version, state.CurveID, state.DidResume)
			return nil
		}
		transport.TLSClientConfig, err = pqtls.ClientConfig(tlsConfig)
		if err != nil {
			return nil, err
		}
		transport.TLSHandshakeTimeout = 10 * time.Second
		transport.DisableKeepAlives = true
		client.CheckRedirect = func(*http.Request, []*http.Request) error {
			return errors.New("strict osnadmin refuses redirects")
		}
		return client, nil
	}
	if timeShift > 0 {
		tlsConfig.Time = func() time.Time {
			return time.Now().Add((-1) * timeShift)
		}
	}

	return client, nil
}

func httpDo(req *http.Request, caCertPool *x509.CertPool, tlsClientCert tls.Certificate) (*http.Response, error) {
	return httpDoTimeShift(req, caCertPool, tlsClientCert, 0)
}

func httpDoTimeShift(req *http.Request, caCertPool *x509.CertPool, tlsClientCert tls.Certificate, timeShift time.Duration) (*http.Response, error) {
	client, err := httpClient(req, caCertPool, tlsClientCert, timeShift)
	if err != nil {
		return nil, err
	}
	return client.Do(req)
}

func httpGet(url string, caCertPool *x509.CertPool, tlsClientCert tls.Certificate) (*http.Response, error) {
	return httpGetTimeShift(url, caCertPool, tlsClientCert, 0)
}

func httpGetTimeShift(url string, caCertPool *x509.CertPool, tlsClientCert tls.Certificate, timeShift time.Duration) (*http.Response, error) {
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	return httpDoTimeShift(req, caCertPool, tlsClientCert, timeShift)
}
