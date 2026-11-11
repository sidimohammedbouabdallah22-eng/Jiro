package gateway

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/sidimohammedbouabdallah22-eng/Jiro/internal/certificates"
)

func TestAdministrationCertificateHealthTracksExpiryAndReloadRecovery(t *testing.T) {
	directory := t.TempDir()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certPath, keyPath := filepath.Join(directory, "cert.pem"), filepath.Join(directory, "key.pem")
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0600); err != nil {
		t.Fatal(err)
	}
	writeCertificate := func(days int) {
		t.Helper()
		template := &x509.Certificate{SerialNumber: big.NewInt(int64(days)), DNSNames: []string{"console.jiro.test"},
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Duration(days) * 24 * time.Hour),
			KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, BasicConstraintsValid: true}
		der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600); err != nil {
			t.Fatal(err)
		}
	}
	writeCertificate(7)
	manager, err := certificates.New(certPath, keyPath, []string{"console.jiro.test"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	g, err := New(filepath.Join(directory, "policy.json"))
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close(context.Background())
	g.SetAdministrationCertificates(manager)
	if health := g.Health(); !health.Ready || health.Healthy || health.Checks["administration_certificate_healthy"] {
		t.Fatalf("administration expiry missing from health %+v", health)
	}
	metrics := monitoringSamples(t, g.metricsText())
	if metrics["openwaf_admin_tls_expiring"] != 1 || metrics["openwaf_admin_tls_healthy"] != 0 {
		t.Fatalf("administration expiry missing from metrics %+v", metrics)
	}
	writeCertificate(90)
	if err := manager.Reload(); err != nil {
		t.Fatal(err)
	}
	if health := g.Health(); !health.Healthy || !health.Checks["administration_certificate_healthy"] {
		t.Fatalf("administration renewal remained degraded %+v", health)
	}
	if err := os.WriteFile(keyPath, []byte("invalid qualification key"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := manager.Reload(); err == nil {
		t.Fatal("invalid administration key activated")
	}
	if g.Health().Healthy || g.AdministrationCertificateStatus().Healthy {
		t.Fatal("management reload failure did not degrade health")
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0600); err != nil {
		t.Fatal(err)
	}
	if err := manager.Reload(); err != nil {
		t.Fatal(err)
	}
	if !g.Health().Healthy || !g.AdministrationCertificateStatus().Healthy {
		t.Fatal("management health did not recover")
	}
}
