package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"time"
)

type TLSClient struct {
	timeout time.Duration
}

func NewTLSClient(timeout time.Duration) *TLSClient {
	return &TLSClient{timeout: timeout}
}

func (t *TLSClient) GetCertificate(ctx context.Context, ip, serverName string) (*x509.Certificate, error) {
	dialer := &net.Dialer{
		Timeout: t.timeout,
	}

	conn, err := dialer.DialContext(ctx, "tcp", ip+":443")
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	config := &tls.Config{
		ServerName:         serverName,
		InsecureSkipVerify: true,
	}

	tlsConn := tls.Client(conn, config)
	tlsConn.SetDeadline(time.Now().Add(t.timeout))

	err = tlsConn.Handshake()
	if err != nil {
		return nil, err
	}
	defer tlsConn.Close()

	state := tlsConn.ConnectionState()
	if len(state.PeerCertificates) == 0 {
		return nil, nil
	}

	return state.PeerCertificates[0], nil
}
