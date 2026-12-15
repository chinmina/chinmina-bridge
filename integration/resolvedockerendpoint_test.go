package integration_test

import (
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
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
