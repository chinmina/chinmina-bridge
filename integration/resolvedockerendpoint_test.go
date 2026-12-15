package integration_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"log"
	"maps"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/testcontainers/testcontainers-go"
)

func TestResolveDockerEndpoint_HostPropertiesPrecedence(t *testing.T) {
	t.Parallel()

	binDir := t.TempDir()
	sockPath := shortUnixSocket(t, "ctx", "docker.sock")
	writeMockDockerCLI(t, binDir, mockDockerContext{
		name:     "orbstack",
		endpoint: "unix://" + sockPath,
	})

	testCases := []struct {
		name           string
		propertiesBody string
		wantEndpoint   string
	}{
		{
			name:           "equals separator overrides context",
			propertiesBody: "docker.host=tcp://127.0.0.1:2375\n",
			wantEndpoint:   "",
		},
		{
			name:           "colon separator overrides context",
			propertiesBody: "docker.host: tcp://127.0.0.1:2375\n",
			wantEndpoint:   "",
		},
		{
			name:           "space separator overrides context",
			propertiesBody: "docker.host tcp://127.0.0.1:2375\n",
			wantEndpoint:   "",
		},
		{
			name:           "tab separator overrides context",
			propertiesBody: "docker.host\ttcp://127.0.0.1:2375\n",
			wantEndpoint:   "",
		},
		{
			name:           "tc.host with space separator overrides context",
			propertiesBody: "tc.host unix:///tmp/custom-tc.sock\n",
			wantEndpoint:   "",
		},
		{
			name:           "indented property with space separator overrides context",
			propertiesBody: "  docker.host tcp://127.0.0.1:2375  \n",
			wantEndpoint:   "",
		},
		{
			name:           "escaped dot in docker.host overrides context",
			propertiesBody: "docker\\.host=unix:///custom.sock\n",
			wantEndpoint:   "",
		},
		{
			name:           "escaped dot in tc.host overrides context",
			propertiesBody: "tc\\.host: unix:///custom.sock\n",
			wantEndpoint:   "",
		},
		{
			name:           "unicode escape in docker.host overrides context",
			propertiesBody: "docker\\u002ehost tcp://127.0.0.1:2375\n",
			wantEndpoint:   "",
		},
		{
			name:           "escaped delimiter stays part of key and falls through",
			propertiesBody: "docker\\.host\\=other=tcp://ignored:2375\n",
			wantEndpoint:   "unix://" + sockPath,
		},
		{
			name:           "escaped newline in key falls through",
			propertiesBody: "docker\\nhost=tcp://ignored:2375\n",
			wantEndpoint:   "unix://" + sockPath,
		},
		{
			name:           "last assignment empty clears earlier docker.host",
			propertiesBody: "docker.host=tcp://old:2375\ndocker.host=\n",
			wantEndpoint:   "unix://" + sockPath,
		},
		{
			name:           "last assignment non-empty overrides earlier empty",
			propertiesBody: "docker.host=\ndocker.host=tcp://new:2375\n",
			wantEndpoint:   "",
		},
		{
			name:           "cleared tc.host still respects non-empty docker.host",
			propertiesBody: "tc.host=unix:///old.sock\ndocker.host=tcp://kept:2375\ntc.host=\n",
			wantEndpoint:   "",
		},
		{
			name:           "continuation to blank line leaves docker.host empty",
			propertiesBody: "docker.host=\\\n   \n",
			wantEndpoint:   "unix://" + sockPath,
		},
		{
			name:           "multi-line blank continuation on docker.host leaves it empty",
			propertiesBody: "docker.host=\\\n  \\\n   \n",
			wantEndpoint:   "unix://" + sockPath,
		},
		{
			name:           "unrelated key continuation does not populate cleared docker.host",
			propertiesBody: "docker.host=tcp://old:2375\ndocker.host=\nother=value\\\n  continued\n",
			wantEndpoint:   "unix://" + sockPath,
		},
		{
			name:           "continuation to value makes docker.host non-empty",
			propertiesBody: "docker.host=\\\n  tcp://continued:2375\n",
			wantEndpoint:   "",
		},
		{
			name:           "empty value after space and equals falls through",
			propertiesBody: "docker.host   =\n# docker.host tcp://ignored:2375\n! tc.host=ignored\n",
			wantEndpoint:   "unix://" + sockPath,
		},
		{
			name:           "key prefix mismatch falls through",
			propertiesBody: "docker.host_extra tcp://ignored:2375\n",
			wantEndpoint:   "unix://" + sockPath,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			homeDir := t.TempDir()
			err := os.WriteFile(filepath.Join(homeDir, ".testcontainers.properties"), []byte(tc.propertiesBody), 0o600)
			require.NoError(t, err)

			env := testScriptEnv(homeDir, binDir, nil)
			out := runResolver(t, env, "-H")
			assert.Equal(t, tc.wantEndpoint, strings.TrimSpace(out))

			execOut := runResolver(t, env, "-E", "sh", "-c", `printf '%s|%s' "${DOCKER_HOST-UNSET}" "${TESTCONTAINERS_DOCKER_SOCKET_OVERRIDE-UNSET}"`)
			wantExec := "UNSET|UNSET"
			if tc.wantEndpoint != "" {
				wantExec = tc.wantEndpoint + "|UNSET"
			}
			assert.Equal(t, wantExec, execOut)
		})
	}
}

func TestResolveDockerEndpoint_HostAndExecModes(t *testing.T) {
	t.Parallel()

	colimaSock := shortUnixSocket(t, ".colima/default", "docker.sock")
	orbSock := shortUnixSocket(t, ".orbstack/run", "docker.sock")
	rootlessSock := shortUnixSocket(t, "rootless", "docker.sock")

	tlsCompleteDir := createTLSStorageDir(t, "ca.pem", "cert.pem", "key.pem")
	tlsSkipVerifyDir := createTLSStorageDir(t, "cert.pem", "key.pem")
	tlsCAOnlyDir := createTLSStorageDir(t, "ca.pem")
	tlsNoFilesDir := createTLSStorageDir(t)

	testCases := []struct {
		name         string
		ctx          mockDockerContext
		extraEnv     map[string]string
		wantHostMode string
		wantDocker   string
		wantCertPath string
		wantTLSVer   string
		wantSocket   string
	}{
		{
			name: "colima socket sets docker host and socket override",
			ctx: mockDockerContext{
				name:     "colima",
				endpoint: "unix://" + colimaSock,
			},
			wantHostMode: "unix://" + colimaSock,
			wantDocker:   "unix://" + colimaSock,
			wantCertPath: "UNSET",
			wantTLSVer:   "UNSET",
			wantSocket:   "/var/run/docker.sock",
		},
		{
			name: "colima socket preserves existing socket override",
			ctx: mockDockerContext{
				name:     "colima",
				endpoint: "unix://" + colimaSock,
			},
			extraEnv:     map[string]string{"TESTCONTAINERS_DOCKER_SOCKET_OVERRIDE": "/custom.sock"},
			wantHostMode: "unix://" + colimaSock,
			wantDocker:   "unix://" + colimaSock,
			wantCertPath: "UNSET",
			wantTLSVer:   "UNSET",
			wantSocket:   "/custom.sock",
		},
		{
			name: "non-colima unix socket leaves socket override unset",
			ctx: mockDockerContext{
				name:     "orbstack",
				endpoint: "unix://" + orbSock,
			},
			wantHostMode: "unix://" + orbSock,
			wantDocker:   "unix://" + orbSock,
			wantCertPath: "UNSET",
			wantTLSVer:   "UNSET",
			wantSocket:   "UNSET",
		},
		{
			name: "rootless unix socket leaves socket override unset",
			ctx: mockDockerContext{
				name:     "rootless",
				endpoint: "unix://" + rootlessSock,
			},
			wantHostMode: "unix://" + rootlessSock,
			wantDocker:   "unix://" + rootlessSock,
			wantCertPath: "UNSET",
			wantTLSVer:   "UNSET",
			wantSocket:   "UNSET",
		},
		{
			name: "remote plain tcp endpoint sets docker host without tls vars",
			ctx: mockDockerContext{
				name:     "remote",
				endpoint: "tcp://docker.example.internal:2375",
			},
			wantHostMode: "tcp://docker.example.internal:2375",
			wantDocker:   "tcp://docker.example.internal:2375",
			wantCertPath: "UNSET",
			wantTLSVer:   "UNSET",
			wantSocket:   "UNSET",
		},
		{
			name: "remote mtls context exports DOCKER_CERT_PATH and DOCKER_TLS_VERIFY",
			ctx: mockDockerContext{
				name:        "remote-tls",
				endpoint:    "tcp://docker.example.internal:2376",
				tlsMaterial: "ca.pem,cert.pem,key.pem",
				tlsPath:     tlsCompleteDir,
			},
			wantHostMode: "",
			wantDocker:   "tcp://docker.example.internal:2376",
			wantCertPath: filepath.Join(tlsCompleteDir, "docker"),
			wantTLSVer:   "1",
			wantSocket:   "UNSET",
		},
		{
			name: "remote mtls context preserves existing DOCKER_CERT_PATH and empty DOCKER_TLS_VERIFY",
			ctx: mockDockerContext{
				name:        "remote-tls",
				endpoint:    "tcp://docker.example.internal:2376",
				tlsMaterial: "ca.pem,cert.pem,key.pem",
				tlsPath:     tlsCompleteDir,
			},
			extraEnv: map[string]string{
				"DOCKER_CERT_PATH":  "/custom/certs",
				"DOCKER_TLS_VERIFY": "",
			},
			wantHostMode: "tcp://docker.example.internal:2376",
			wantDocker:   "tcp://docker.example.internal:2376",
			wantCertPath: "/custom/certs",
			wantTLSVer:   "",
			wantSocket:   "UNSET",
		},
		{
			name: "remote mtls context with existing DOCKER_CERT_PATH enables DOCKER_TLS_VERIFY when unset",
			ctx: mockDockerContext{
				name:        "remote-tls",
				endpoint:    "tcp://docker.example.internal:2376",
				tlsMaterial: "ca.pem,cert.pem,key.pem",
				tlsPath:     tlsCompleteDir,
			},
			extraEnv: map[string]string{
				"DOCKER_CERT_PATH": "/custom/certs",
			},
			wantHostMode: "",
			wantDocker:   "tcp://docker.example.internal:2376",
			wantCertPath: "/custom/certs",
			wantTLSVer:   "1",
			wantSocket:   "UNSET",
		},
		{
			name: "remote skip-tls-verify context with existing DOCKER_CERT_PATH leaves DOCKER_TLS_VERIFY unset",
			ctx: mockDockerContext{
				name:          "remote-skip-tls",
				endpoint:      "tcp://docker.example.internal:2376",
				skipTLSVerify: true,
				tlsMaterial:   "cert.pem,key.pem",
				tlsPath:       tlsSkipVerifyDir,
			},
			extraEnv: map[string]string{
				"DOCKER_CERT_PATH": "/custom/certs",
			},
			wantHostMode: "tcp://docker.example.internal:2376",
			wantDocker:   "tcp://docker.example.internal:2376",
			wantCertPath: "/custom/certs",
			wantTLSVer:   "UNSET",
			wantSocket:   "UNSET",
		},
		{
			name: "remote skip-tls-verify context with client certs exports DOCKER_CERT_PATH only",
			ctx: mockDockerContext{
				name:          "remote-skip-tls",
				endpoint:      "tcp://docker.example.internal:2376",
				skipTLSVerify: true,
				tlsMaterial:   "cert.pem,key.pem",
				tlsPath:       tlsSkipVerifyDir,
			},
			wantHostMode: "",
			wantDocker:   "tcp://docker.example.internal:2376",
			wantCertPath: filepath.Join(tlsSkipVerifyDir, "docker"),
			wantTLSVer:   "UNSET",
			wantSocket:   "UNSET",
		},
		{
			name: "remote ca-only context without client keypair is not exported",
			ctx: mockDockerContext{
				name:        "remote-ca-only",
				endpoint:    "tcp://docker.example.internal:2376",
				tlsMaterial: "ca.pem",
				tlsPath:     tlsCAOnlyDir,
			},
			wantHostMode: "",
			wantDocker:   "UNSET",
			wantCertPath: "UNSET",
			wantTLSVer:   "UNSET",
			wantSocket:   "UNSET",
		},
		{
			name: "remote skip-tls-verify without client certs is not exported",
			ctx: mockDockerContext{
				name:          "remote-skip-nocerts",
				endpoint:      "tcp://docker.example.internal:2376",
				skipTLSVerify: true,
				tlsPath:       tlsNoFilesDir,
			},
			wantHostMode: "",
			wantDocker:   "UNSET",
			wantCertPath: "UNSET",
			wantTLSVer:   "UNSET",
			wantSocket:   "UNSET",
		},
		{
			name: "missing unix socket falls back without setting docker host",
			ctx: mockDockerContext{
				name:     "missing",
				endpoint: "unix:///nonexistent/test/docker.sock",
			},
			wantHostMode: "",
			wantDocker:   "UNSET",
			wantCertPath: "UNSET",
			wantTLSVer:   "UNSET",
			wantSocket:   "UNSET",
		},
		{
			name: "explicit DOCKER_HOST is preserved untouched",
			ctx: mockDockerContext{
				name:     "colima",
				endpoint: "unix://" + colimaSock,
			},
			extraEnv:     map[string]string{"DOCKER_HOST": "tcp://explicit.example:2375"},
			wantHostMode: "tcp://explicit.example:2375",
			wantDocker:   "tcp://explicit.example:2375",
			wantCertPath: "UNSET",
			wantTLSVer:   "UNSET",
			wantSocket:   "UNSET",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			homeDir := t.TempDir()
			binDir := t.TempDir()
			writeMockDockerCLI(t, binDir, tc.ctx)

			env := testScriptEnv(homeDir, binDir, tc.extraEnv)

			hostOut := runResolver(t, env, "-H")
			assert.Equal(t, tc.wantHostMode, strings.TrimSpace(hostOut))

			got := runResolver(t, env, "-E", "sh", "-c",
				`printf '%s|%s|%s|%s' "${DOCKER_HOST-UNSET}" "${DOCKER_CERT_PATH-UNSET}" "${DOCKER_TLS_VERIFY-UNSET}" "${TESTCONTAINERS_DOCKER_SOCKET_OVERRIDE-UNSET}"`)
			want := strings.Join([]string{tc.wantDocker, tc.wantCertPath, tc.wantTLSVer, tc.wantSocket}, "|")
			assert.Equal(t, want, got)
		})
	}
}

func TestResolveDockerEndpoint_EffectiveTLSVerification(t *testing.T) {
	t.Parallel()

	exe, err := os.Executable()
	require.NoError(t, err)

	trustedCA := generateTestCA(t, "Trusted Test Docker CA")
	untrustedCA := generateTestCA(t, "Untrusted Test Docker CA")

	trustedServerCert := signTestCert(t, trustedCA, false, []net.IP{net.ParseIP("127.0.0.1")})
	untrustedServerCert := signTestCert(t, untrustedCA, false, []net.IP{net.ParseIP("127.0.0.1")})
	clientCertPEM, clientKeyPEM := signTestCertPEM(t, trustedCA, true, nil)

	caPool := x509.NewCertPool()
	caPool.AddCert(trustedCA.cert)

	trustedSrv := startMockDockerTLSServer(t, trustedServerCert, caPool)
	untrustedSrv := startMockDockerTLSServer(t, untrustedServerCert, caPool)

	tlsCompleteDir := writePEMStorageDir(t, true, map[string][]byte{
		"ca.pem":   trustedCA.certPEM,
		"cert.pem": clientCertPEM,
		"key.pem":  clientKeyPEM,
	})
	tlsSkipVerifyDir := writePEMStorageDir(t, true, map[string][]byte{
		"cert.pem": clientCertPEM,
		"key.pem":  clientKeyPEM,
	})
	customCertDir := writePEMStorageDir(t, false, map[string][]byte{
		"ca.pem":   trustedCA.certPEM,
		"cert.pem": clientCertPEM,
		"key.pem":  clientKeyPEM,
	})

	trustedEndpoint := strings.Replace(trustedSrv.URL, "https://", "tcp://", 1)
	untrustedEndpoint := strings.Replace(untrustedSrv.URL, "https://", "tcp://", 1)

	testCases := []struct {
		name         string
		ctx          mockDockerContext
		extraEnv     map[string]string
		expectTLSErr bool
	}{
		{
			name: "context mTLS verifies trusted server certificate",
			ctx: mockDockerContext{
				name:        "remote-tls",
				endpoint:    trustedEndpoint,
				tlsMaterial: "ca.pem,cert.pem,key.pem",
				tlsPath:     tlsCompleteDir,
			},
			expectTLSErr: false,
		},
		{
			name: "context mTLS rejects untrusted server certificate",
			ctx: mockDockerContext{
				name:        "remote-tls",
				endpoint:    untrustedEndpoint,
				tlsMaterial: "ca.pem,cert.pem,key.pem",
				tlsPath:     tlsCompleteDir,
			},
			expectTLSErr: true,
		},
		{
			name: "existing DOCKER_CERT_PATH with unset DOCKER_TLS_VERIFY accepts trusted server",
			ctx: mockDockerContext{
				name:        "remote-tls",
				endpoint:    trustedEndpoint,
				tlsMaterial: "ca.pem,cert.pem,key.pem",
				tlsPath:     tlsCompleteDir,
			},
			extraEnv: map[string]string{
				"DOCKER_CERT_PATH": customCertDir,
			},
			expectTLSErr: false,
		},
		{
			name: "existing DOCKER_CERT_PATH with unset DOCKER_TLS_VERIFY rejects untrusted server",
			ctx: mockDockerContext{
				name:        "remote-tls",
				endpoint:    untrustedEndpoint,
				tlsMaterial: "ca.pem,cert.pem,key.pem",
				tlsPath:     tlsCompleteDir,
			},
			extraEnv: map[string]string{
				"DOCKER_CERT_PATH": customCertDir,
			},
			expectTLSErr: true,
		},
		{
			name: "existing DOCKER_CERT_PATH with explicit empty DOCKER_TLS_VERIFY skips verification",
			ctx: mockDockerContext{
				name:        "remote-tls",
				endpoint:    untrustedEndpoint,
				tlsMaterial: "ca.pem,cert.pem,key.pem",
				tlsPath:     tlsCompleteDir,
			},
			extraEnv: map[string]string{
				"DOCKER_CERT_PATH":  customCertDir,
				"DOCKER_TLS_VERIFY": "",
			},
			expectTLSErr: false,
		},
		{
			name: "skip-tls-verify context accepts untrusted server while presenting client cert",
			ctx: mockDockerContext{
				name:          "remote-skip-tls",
				endpoint:      untrustedEndpoint,
				skipTLSVerify: true,
				tlsMaterial:   "cert.pem,key.pem",
				tlsPath:       tlsSkipVerifyDir,
			},
			expectTLSErr: false,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			homeDir := t.TempDir()
			binDir := t.TempDir()
			writeMockDockerCLI(t, binDir, tc.ctx)

			extra := make(map[string]string, len(tc.extraEnv)+2)
			maps.Copy(extra, tc.extraEnv)
			extra["GO_WANT_DOCKER_TLS_HEALTH"] = "1"
			if tc.expectTLSErr {
				extra["GO_EXPECT_TLS_ERR"] = "1"
			}

			env := testScriptEnv(homeDir, binDir, extra)
			out := runResolver(t, env, "-E", exe, "-test.run=^TestResolveDockerEndpoint_EffectiveTLSVerificationHelper$")
			assert.Contains(t, out, "PASS")
		})
	}
}

func TestResolveDockerEndpoint_EffectiveTLSVerificationHelper(t *testing.T) {
	if os.Getenv("GO_WANT_DOCKER_TLS_HEALTH") != "1" {
		return
	}

	provider, err := testcontainers.NewDockerProvider(
		testcontainers.WithLogger(log.New(io.Discard, "", 0)),
	)
	if os.Getenv("GO_EXPECT_TLS_ERR") == "1" {
		if err == nil {
			defer func() { _ = provider.Close() }()
			err = provider.Health(t.Context())
		}
		require.Error(t, err)
		var unknownAuth x509.UnknownAuthorityError
		assert.ErrorAs(t, err, &unknownAuth)
		return
	}

	require.NoError(t, err)
	defer func() { _ = provider.Close() }()
	require.NoError(t, provider.Health(t.Context()))
}

type testCA struct {
	key     *ecdsa.PrivateKey
	cert    *x509.Certificate
	certPEM []byte
}

func generateTestCA(t *testing.T, cn string) testCA {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)

	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	return testCA{key: key, cert: cert, certPEM: certPEM}
}

func signTestCertPEM(t *testing.T, ca testCA, isClient bool, ips []net.IP) ([]byte, []byte) {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	extUsage := x509.ExtKeyUsageServerAuth
	if isClient {
		extUsage = x509.ExtKeyUsageClientAuth
	}

	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "test-docker-endpoint"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{extUsage},
		IPAddresses:  ips,
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &key.PublicKey, ca.key)
	require.NoError(t, err)

	keyDER, err := x509.MarshalECPrivateKey(key)
	require.NoError(t, err)

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return certPEM, keyPEM
}

func signTestCert(t *testing.T, ca testCA, isClient bool, ips []net.IP) tls.Certificate {
	t.Helper()

	certPEM, keyPEM := signTestCertPEM(t, ca, isClient, ips)
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	require.NoError(t, err)
	return cert
}

func startMockDockerTLSServer(t *testing.T, serverCert tls.Certificate, clientCAs *x509.CertPool) *httptest.Server {
	t.Helper()

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{}`))
	}))
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.TLS = &tls.Config{
		Certificates: []tls.Certificate{serverCert},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    clientCAs,
		MinVersion:   tls.VersionTLS12,
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

func writePEMStorageDir(t *testing.T, withDockerSubdir bool, files map[string][]byte) string {
	t.Helper()

	base := t.TempDir()
	target := base
	if withDockerSubdir {
		target = filepath.Join(base, "docker")
		require.NoError(t, os.MkdirAll(target, 0o700))
	}

	for name, content := range files {
		require.NoError(t, os.WriteFile(filepath.Join(target, name), content, 0o600))
	}
	return base
}

type mockDockerContext struct {
	name          string
	endpoint      string
	skipTLSVerify bool
	tlsMaterial   string
	tlsPath       string
}

func createTLSStorageDir(t *testing.T, filenames ...string) string {
	t.Helper()

	base := t.TempDir()
	dockerDir := filepath.Join(base, "docker")
	require.NoError(t, os.MkdirAll(dockerDir, 0o700))

	for _, name := range filenames {
		require.NoError(t, os.WriteFile(filepath.Join(dockerDir, name), []byte("stub-pem"), 0o600))
	}
	return base
}

func shortUnixSocket(t *testing.T, relDir, name string) string {
	t.Helper()

	baseDir, err := os.MkdirTemp("", "rde-*")
	require.NoError(t, err)
	t.Cleanup(func() {
		_ = os.RemoveAll(baseDir)
	})

	dir := filepath.Join(baseDir, relDir)
	require.NoError(t, os.MkdirAll(dir, 0o700))

	sockPath := filepath.Join(dir, name)
	listener, err := (&net.ListenConfig{}).Listen(t.Context(), "unix", sockPath)
	require.NoError(t, err)
	t.Cleanup(func() {
		_ = listener.Close()
	})

	return sockPath
}

func writeMockDockerCLI(t *testing.T, binDir string, ctx mockDockerContext) {
	t.Helper()

	skipTLS := "false"
	if ctx.skipTLSVerify {
		skipTLS = "true"
	}
	tlsInfo := skipTLS + "|" + ctx.tlsMaterial + "|" + ctx.tlsPath

	script := "#!/bin/sh\n" +
		"if [ \"$1\" = \"context\" ] && [ \"$2\" = \"show\" ]; then printf '%s\\n' '" + ctx.name + "'; exit 0; fi\n" +
		"if [ \"$1\" = \"context\" ] && [ \"$2\" = \"inspect\" ]; then\n" +
		"  case \"$*\" in\n" +
		"    *SkipTLSVerify*) printf '%s\\n' '" + tlsInfo + "' ;;\n" +
		"    *) printf '%s\\n' '" + ctx.endpoint + "' ;;\n" +
		"  esac\n" +
		"  exit 0\n" +
		"fi\n" +
		"exit 1\n"

	err := os.WriteFile(filepath.Join(binDir, "docker"), []byte(script), 0o700)
	require.NoError(t, err)
}

func testScriptEnv(homeDir, binDir string, extra map[string]string) []string {
	env := make([]string, 0, 2+len(extra))
	env = append(env,
		"HOME="+homeDir,
		"PATH="+binDir+":"+os.Getenv("PATH"),
	)
	for k, v := range extra {
		env = append(env, k+"="+v)
	}
	return env
}

func runResolver(t *testing.T, env []string, args ...string) string {
	t.Helper()

	cmd := exec.CommandContext(t.Context(), "./resolve-docker-endpoint.sh", args...)
	cmd.Env = env
	out, err := cmd.CombinedOutput()
	require.NoErrorf(t, err, "resolve-docker-endpoint.sh %v failed: %s", args, string(out))
	return string(out)
}
