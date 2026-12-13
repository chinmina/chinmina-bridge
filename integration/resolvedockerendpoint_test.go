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
	writeMockDockerCLI(t, binDir, "orbstack", "unix://"+sockPath)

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

	testCases := []struct {
		name       string
		ctx        string
		endpoint   string
		extraEnv   map[string]string
		wantDocker string
		wantSocket string
	}{
		{
			name:       "colima socket sets docker host and socket override",
			ctx:        "colima",
			endpoint:   "unix://" + colimaSock,
			wantDocker: "unix://" + colimaSock,
			wantSocket: "/var/run/docker.sock",
		},
		{
			name:       "colima socket preserves existing socket override",
			ctx:        "colima",
			endpoint:   "unix://" + colimaSock,
			extraEnv:   map[string]string{"TESTCONTAINERS_DOCKER_SOCKET_OVERRIDE": "/custom.sock"},
			wantDocker: "unix://" + colimaSock,
			wantSocket: "/custom.sock",
		},
		{
			name:       "non-colima unix socket leaves socket override unset",
			ctx:        "orbstack",
			endpoint:   "unix://" + orbSock,
			wantDocker: "unix://" + orbSock,
			wantSocket: "UNSET",
		},
		{
			name:       "rootless unix socket leaves socket override unset",
			ctx:        "rootless",
			endpoint:   "unix://" + rootlessSock,
			wantDocker: "unix://" + rootlessSock,
			wantSocket: "UNSET",
		},
		{
			name:       "remote tcp endpoint sets docker host without socket override",
			ctx:        "remote",
			endpoint:   "tcp://docker.example.internal:2376",
			wantDocker: "tcp://docker.example.internal:2376",
			wantSocket: "UNSET",
		},
		{
			name:       "missing unix socket falls back without setting docker host",
			ctx:        "missing",
			endpoint:   "unix:///nonexistent/test/docker.sock",
			wantDocker: "UNSET",
			wantSocket: "UNSET",
		},
		{
			name:       "explicit DOCKER_HOST is preserved untouched",
			ctx:        "colima",
			endpoint:   "unix://" + colimaSock,
			extraEnv:   map[string]string{"DOCKER_HOST": "tcp://explicit.example:2375"},
			wantDocker: "tcp://explicit.example:2375",
			wantSocket: "UNSET",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			homeDir := t.TempDir()
			binDir := t.TempDir()
			writeMockDockerCLI(t, binDir, tc.ctx, tc.endpoint)

			env := testScriptEnv(homeDir, binDir, tc.extraEnv)
			got := runResolver(t, env, "-E", "sh", "-c", `printf '%s|%s' "${DOCKER_HOST-UNSET}" "${TESTCONTAINERS_DOCKER_SOCKET_OVERRIDE-UNSET}"`)
			assert.Equal(t, tc.wantDocker+"|"+tc.wantSocket, got)
		})
	}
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

func writeMockDockerCLI(t *testing.T, binDir, ctxName, endpoint string) {
	t.Helper()

	script := "#!/bin/sh\n" +
		"if [ \"$1\" = \"context\" ] && [ \"$2\" = \"show\" ]; then printf '%s\\n' '" + ctxName + "'; exit 0; fi\n" +
		"if [ \"$1\" = \"context\" ] && [ \"$2\" = \"inspect\" ]; then printf '%s\\n' '" + endpoint + "'; exit 0; fi\n" +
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
