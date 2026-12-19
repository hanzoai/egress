package egress

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"os"
	"sync"

	"github.com/valyala/fasthttp"
	"zap-proto.io/go/transport"
	zaphttp "zap-proto.io/http"
	"zap-proto.io/zip"
)

const (
	schemeZAPPQTLS   = "egress-zap-pqtls"
	schemeHTTPSPQTLS = "egress-https-pqtls"
)

var (
	pqTransportOnce sync.Once
	pqTLSByAddr     sync.Map // string (scheme+"://"+addr) -> *tls.Config
)

func ensurePQTransports() {
	pqTransportOnce.Do(func() {
		zip.RegisterTransport(schemeZAPPQTLS, zip.Transport{
			Serve: func(addr string, h fasthttp.RequestHandler) zip.Server {
				cfg, _ := pqTLSByAddr.Load(schemeZAPPQTLS + "://" + addr)
				tlsCfg, _ := cfg.(*tls.Config)
				return &pqZAPServer{
					addr:   addr,
					tlsCfg: tlsCfg,
					srv: &zaphttp.Server{
						Network: zip.NetworkOf(addr),
						Addr:    addr,
						Handler: h,
					},
				}
			},
		})
		zip.RegisterTransport(schemeHTTPSPQTLS, zip.Transport{
			Serve: func(addr string, h fasthttp.RequestHandler) zip.Server {
				cfg, _ := pqTLSByAddr.Load(schemeHTTPSPQTLS + "://" + addr)
				tlsCfg, _ := cfg.(*tls.Config)
				return &pqHTTPServer{
					addr:   addr,
					tlsCfg: tlsCfg,
					srv:    &fasthttp.Server{Handler: h},
				}
			},
		})
	})
}

func registerPQTLSAddr(scheme, addr string, tlsCfg *tls.Config, cleanups *[]func()) string {
	ensurePQTransports()
	full := scheme + "://" + addr
	pqTLSByAddr.Store(full, tlsCfg)
	*cleanups = append(*cleanups, func() { pqTLSByAddr.Delete(full) })
	return full
}

// loadPQTLSServerConfig builds a fail-closed post-quantum TLS 1.3 server config:
//   - TLS 1.3 only (MinVersion = MaxVersion = VersionTLS13)
//   - Key exchange: MLKEM1024 preferred, X25519MLKEM768 accepted; zero P-256 / classical curves
//   - Certificates: FIPS 204 ML-DSA (ML-DSA-44/65/87) required on server chain,
//     and on CA + client chains when caFile is provided for mTLS.
func loadPQTLSServerConfig(certFile, keyFile, caFile string) (*tls.Config, error) {
	if certFile == "" || keyFile == "" {
		return nil, errors.New("egress: PQ-TLS requires both -tls-cert and -tls-key")
	}
	pair, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, fmt.Errorf("egress: load PQ-TLS keypair: %w", err)
	}
	if len(pair.Certificate) == 0 {
		return nil, errors.New("egress: empty PQ-TLS certificate chain")
	}
	for i, der := range pair.Certificate {
		c, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, fmt.Errorf("egress: parse PQ-TLS cert[%d]: %w", i, err)
		}
		if !transport.IsPQCert(c) {
			return nil, fmt.Errorf("egress: PQ-TLS cert[%d] uses %v/%v, require FIPS 204 ML-DSA", i, c.PublicKeyAlgorithm, c.SignatureAlgorithm)
		}
	}

	base := &tls.Config{
		Certificates:           []tls.Certificate{pair},
		MinVersion:             tls.VersionTLS13,
		MaxVersion:             tls.VersionTLS13,
		CurvePreferences:       []tls.CurveID{tls.MLKEM1024, tls.X25519MLKEM768},
		SessionTicketsDisabled: true,
	}

	requireClientCert := caFile != ""
	if requireClientCert {
		caData, err := os.ReadFile(caFile)
		if err != nil {
			return nil, fmt.Errorf("egress: read PQ-TLS CA %q: %w", caFile, err)
		}
		pool, err := parsePQCertPool(caData)
		if err != nil {
			return nil, fmt.Errorf("egress: parse PQ-TLS CA %q: %w", caFile, err)
		}
		base.ClientCAs = pool
		base.ClientAuth = tls.RequireAndVerifyClientCert
	}

	base.VerifyConnection = func(cs tls.ConnectionState) error {
		if err := transport.VerifyPQTLSState(&cs); err != nil {
			return err
		}
		if requireClientCert && len(cs.PeerCertificates) == 0 {
			return fmt.Errorf("%w: missing client ML-DSA certificate", transport.ErrPurePQRequired)
		}
		for i, c := range cs.PeerCertificates {
			if !transport.IsPQCert(c) {
				return fmt.Errorf("%w: peer cert[%d] uses %v/%v, require ML-DSA",
					transport.ErrPurePQRequired, i, c.PublicKeyAlgorithm, c.SignatureAlgorithm)
			}
		}
		for ci, chain := range cs.VerifiedChains {
			for i, c := range chain {
				if !transport.IsPQCert(c) {
					return fmt.Errorf("%w: verified chain[%d][%d] uses %v/%v, require ML-DSA",
						transport.ErrPurePQRequired, ci, i, c.PublicKeyAlgorithm, c.SignatureAlgorithm)
				}
			}
		}
		return nil
	}

	return transport.PQTLSConfig(base), nil
}

func parsePQCertPool(pemBytes []byte) (*x509.CertPool, error) {
	pool := x509.NewCertPool()
	rest := bytes.TrimSpace(pemBytes)
	count := 0
	for len(rest) > 0 {
		block, next := pem.Decode(rest)
		if block == nil || block.Type != "CERTIFICATE" {
			return nil, errors.New("invalid PEM certificate block in CA bundle")
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parse CA cert: %w", err)
		}
		if !cert.IsCA || !transport.IsPQCert(cert) {
			return nil, fmt.Errorf("CA cert %q must be a FIPS 204 ML-DSA CA (got IsCA=%v, %v/%v)",
				cert.Subject.CommonName, cert.IsCA, cert.PublicKeyAlgorithm, cert.SignatureAlgorithm)
		}
		pool.AddCert(cert)
		count++
		rest = bytes.TrimSpace(next)
	}
	if count == 0 {
		return nil, errors.New("empty CA bundle")
	}
	return pool, nil
}

type pqZAPServer struct {
	addr   string
	tlsCfg *tls.Config
	srv    *zaphttp.Server
}

func (z *pqZAPServer) ListenAndServe() error {
	ln, err := net.Listen(zip.NetworkOf(z.addr), z.addr)
	if err != nil {
		return err
	}
	return z.srv.Serve(transport.WrapPQListener(ln, z.tlsCfg))
}

func (z *pqZAPServer) Close() error {
	return z.srv.Close()
}

type pqHTTPServer struct {
	addr   string
	tlsCfg *tls.Config
	srv    *fasthttp.Server
}

func (h *pqHTTPServer) ListenAndServe() error {
	ln, err := net.Listen(zip.NetworkOf(h.addr), h.addr)
	if err != nil {
		return err
	}
	return h.srv.Serve(transport.WrapPQListener(ln, h.tlsCfg))
}

func (h *pqHTTPServer) Close() error {
	return h.srv.Shutdown()
}
