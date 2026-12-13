#!/bin/bash
#
# Resolve the local Docker daemon endpoint for two consumers:
#   - Default (compose) mode: resolves how traefik reaches the Docker API from
#     inside its container and writes DOCKER_SOCKET / DOCKER_ENDPOINT to
#     .docker-endpoint.env for `just docker ...`.
#   - Host modes (-H / -E): resolves the host-side DOCKER_HOST URL when a
#     non-default context (e.g. OrbStack, Colima) is active, preserving
#     explicit DOCKER_HOST, ~/.testcontainers.properties, and rootless fallback.
#     When a host-side Colima socket is selected, -E also exports
#     TESTCONTAINERS_DOCKER_SOCKET_OVERRIDE=/var/run/docker.sock unless set.
#
# Usage: resolve-docker-endpoint.sh [-H] [-E] [-h] [ENDPOINT | COMMAND...]
#
# ENDPOINT overrides discovery, for testing a path the local docker setup does
# not use: `./resolve-docker-endpoint.sh tcp://localhost:2375`.

set -euo pipefail

# Port assumed when a tcp endpoint omits one.
readonly DEFAULT_DOCKER_PORT=2375

# Default Unix socket path used by standard local Docker installs.
readonly DEFAULT_DOCKER_SOCKET='/var/run/docker.sock'

# Hostname that resolves to this host from inside a container.
readonly CONTAINER_HOST_ALIAS='host.docker.internal'

# Generated env file, consumed by `just docker ...`.
readonly OUTPUT_FILE='.docker-endpoint.env'

# Discovered host-mode environment outputs populated by discover_host_env.
RESOLVED_DOCKER_HOST=''
RESOLVED_SOCKET_OVERRIDE=''

# Entry point. Parses options and dispatches to host or compose resolution.
main() {
  local mode='compose'
  local flag

  while getopts 'HEh' flag; do
    case "${flag}" in
      H)
        if [[ "${mode}" != 'compose' && "${mode}" != 'host' ]]; then
          err "error: -H and -E cannot be used together"
          return 1
        fi
        mode='host'
        ;;
      E)
        if [[ "${mode}" != 'compose' && "${mode}" != 'exec' ]]; then
          err "error: -H and -E cannot be used together"
          return 1
        fi
        mode='exec'
        ;;
      h)
        usage
        return 0
        ;;
      *)
        err "Try '$0 -h' for usage."
        return 1
        ;;
    esac
  done
  shift "$(( OPTIND - 1 ))"

  case "${mode}" in
    host)
      if (( $# > 1 )); then
        err "error: expected at most one ENDPOINT argument"
        return 1
      fi
      resolve_host_mode "${1:-}"
      ;;
    exec)
      exec_with_host_env "$@"
      ;;
    compose)
      if (( $# > 1 )); then
        err "error: expected at most one ENDPOINT argument"
        return 1
      fi
      resolve_compose_mode "${1:-}"
      ;;
  esac
}

# Print a message to STDERR.
err() {
  echo "$*" >&2
}

# Print usage instructions to STDOUT.
usage() {
  cat <<'EOF'
Usage: resolve-docker-endpoint.sh [-H] [-E] [-h] [ENDPOINT | COMMAND...]

Options:
  -H  Print the host-side DOCKER_HOST URL (for host tools such as
      testcontainers) instead of writing .docker-endpoint.env.
  -E  Export resolved host-side Docker env vars when needed and exec COMMAND.
  -h  Show this help message and exit.
EOF
}

# Echo the active docker context name, or empty if unavailable.
active_context_name() {
  command -v docker >/dev/null 2>&1 || return 0
  docker context show 2>/dev/null || true
}

# Echo the DockerEndpoint of the active docker context, or empty if unavailable.
active_context_endpoint() {
  command -v docker >/dev/null 2>&1 || return 0
  docker context inspect --format '{{.Endpoints.docker.Host}}' \
    2>/dev/null || true
}

# Echo the docker endpoint URL in docker CLI precedence: explicit argument,
# then DOCKER_HOST, then the active docker context.
resolve_endpoint() {
  local explicit="${1:-}"

  if [[ -n "${explicit}" ]]; then
    printf '%s\n' "${explicit}"
    return 0
  fi

  if [[ -n "${DOCKER_HOST:-}" ]]; then
    printf '%s\n' "${DOCKER_HOST}"
    return 0
  fi

  active_context_endpoint
}

# Echo the host and port of a URL, space separated, defaulting the port when
# the URL omits one. Handles bracketed IPv6 literals.
split_hostport() {
  local hostport="${1#*://}" host port

  case "${hostport}" in
    \[*\]*)
      host="${hostport%%\]*}"
      host="${host#\[}"
      port="${hostport##*\]}"
      port="${port#:}"
      ;;
    *:*)
      host="${hostport%%:*}"
      port="${hostport##*:}"
      ;;
    *)
      host="${hostport}"
      port=''
      ;;
  esac

  printf '%s %s\n' "${host}" "${port:-${DEFAULT_DOCKER_PORT}}"
}

# Atomically write the resolved socket and provider endpoint to the env file.
write_env_file() {
  local socket="$1" provider="$2" tmp

  tmp="$(mktemp "${OUTPUT_FILE}.XXXXXX")"
  trap 'rm -f "${tmp}"' EXIT

  cat > "${tmp}" <<EOF
DOCKER_SOCKET="${socket}"
DOCKER_ENDPOINT="${provider}"
EOF

  mv -f "${tmp}" "${OUTPUT_FILE}"
  trap - EXIT
}

# Return 0 when ~/.testcontainers.properties defines a non-empty tc.host or
# docker.host, so host-mode discovery does not override Testcontainers config.
# Mirrors properties' lexBeforeValue grammar: '=', ':', or whitespace delimiter.
testcontainers_properties_has_host() {
  local props_file="${HOME:-}/.testcontainers.properties"
  local line val

  [[ -n "${HOME:-}" && -f "${props_file}" ]] || return 1

  while IFS= read -r line || [[ -n "${line}" ]]; do
    line="${line#"${line%%[![:space:]]*}"}"
    case "${line}" in
      ''|'#'*|'!'*) continue ;;
    esac
    case "${line}" in
      tc.host*|docker.host*)
        val="${line#tc.host}"
        if [[ "${val}" == "${line}" ]]; then
          val="${line#docker.host}"
        fi
        case "${val}" in
          [[:space:]]*|'='*|':'*)
            val="${val#"${val%%[![:space:]]*}"}"
            val="${val#[=:]}"
            val="${val#"${val%%[![:space:]]*}"}"
            val="${val%"${val##*[![:space:]]}"}"
            if [[ -n "${val}" ]]; then
              return 0
            fi
            ;;
        esac
        ;;
    esac
  done < "${props_file}"

  return 1
}

# Return 0 when a resolved Unix endpoint is a host-side Colima socket that
# maps to /var/run/docker.sock inside the Colima VM.
is_colima_socket() {
  local ctx="$1" endpoint="$2"

  if [[ "${endpoint}" == "unix://${DEFAULT_DOCKER_SOCKET}" ]]; then
    return 1
  fi

  if [[ "${ctx}" == 'colima' || "${ctx}" == colima-* ]]; then
    return 0
  fi

  case "${endpoint}" in
    unix://*/.colima/*/docker.sock|unix://*/.config/colima/*/docker.sock)
      return 0
      ;;
  esac

  return 1
}

# Discover host-mode Docker settings for host tools such as testcontainers.
# Populates RESOLVED_DOCKER_HOST and RESOLVED_SOCKET_OVERRIDE. Preserves
# explicit overrides, ~/.testcontainers.properties, and rootless fallback.
discover_host_env() {
  local explicit="${1:-}"
  local ctx endpoint

  RESOLVED_DOCKER_HOST=''
  RESOLVED_SOCKET_OVERRIDE=''

  if [[ -n "${explicit}" ]]; then
    RESOLVED_DOCKER_HOST="${explicit}"
    return 0
  fi

  if [[ -n "${DOCKER_HOST:-}" ]]; then
    RESOLVED_DOCKER_HOST="${DOCKER_HOST}"
    return 0
  fi

  if testcontainers_properties_has_host; then
    return 0
  fi

  ctx="$(active_context_name)"
  if [[ -z "${ctx}" ]]; then
    return 0
  fi
  if [[ "${ctx}" == 'default' && -S "${DEFAULT_DOCKER_SOCKET}" ]]; then
    return 0
  fi

  endpoint="$(active_context_endpoint)"
  case "${endpoint}" in
    unix://*)
      if [[ -S "${endpoint#unix://}" ]]; then
        RESOLVED_DOCKER_HOST="${endpoint}"
        if is_colima_socket "${ctx}" "${endpoint}" && \
          [[ -z "${TESTCONTAINERS_DOCKER_SOCKET_OVERRIDE+x}" ]]; then
          RESOLVED_SOCKET_OVERRIDE="${DEFAULT_DOCKER_SOCKET}"
        fi
      fi
      ;;
    tcp://*|http://*|https://*)
      RESOLVED_DOCKER_HOST="${endpoint}"
      ;;
    *)
      return 0
      ;;
  esac
}

# Print the host-side DOCKER_HOST URL when needed by host test runners.
resolve_host_mode() {
  discover_host_env "${1:-}"

  if [[ -n "${RESOLVED_DOCKER_HOST}" ]]; then
    printf '%s\n' "${RESOLVED_DOCKER_HOST}"
  fi
}

# Export resolved host-side Docker env vars when needed and exec COMMAND.
exec_with_host_env() {
  if (( $# == 0 )); then
    err "error: -E requires a command to execute"
    return 1
  fi

  discover_host_env ''

  if [[ -n "${RESOLVED_DOCKER_HOST}" && -z "${DOCKER_HOST:-}" ]]; then
    export DOCKER_HOST="${RESOLVED_DOCKER_HOST}"
  fi

  if [[ -n "${RESOLVED_SOCKET_OVERRIDE}" && \
    -z "${TESTCONTAINERS_DOCKER_SOCKET_OVERRIDE+x}" ]]; then
    export TESTCONTAINERS_DOCKER_SOCKET_OVERRIDE="${RESOLVED_SOCKET_OVERRIDE}"
  fi

  exec "$@"
}

# Resolve container-accessible Docker settings and write .docker-endpoint.env.
resolve_compose_mode() {
  local endpoint socket provider host port

  endpoint="$(resolve_endpoint "${1:-}")"

  case "${endpoint}" in
    '')
      err "error: no docker endpoint found: is the docker CLI installed?"
      return 1
      ;;
    unix://*)
      # Bound in below, so traefik uses the container's default path.
      socket="${endpoint#unix://}"
      provider="unix://${DEFAULT_DOCKER_SOCKET}"

      if [[ ! -S "${socket}" ]]; then
        err "error: '${socket}' is not a socket: is docker running?"
        return 1
      fi
      ;;
    tcp://*|http://*|https://*)
      # No socket to bind: /dev/null keeps the compose mount harmless, as
      # traefik never looks at it in this mode.
      socket='/dev/null'
      read -r host port < <(split_hostport "${endpoint}")

      case "${host}" in
        localhost|127.0.0.1|0.0.0.0|::1)
          # The daemon listens on this host, not in the container's netns.
          provider="tcp://${CONTAINER_HOST_ALIAS}:${port}"
          ;;
        *:*)
          # Bracket IPv6 literals; split_hostport stripped them.
          provider="tcp://[${host}]:${port}"
          ;;
        *)
          provider="tcp://${host}:${port}"
          ;;
      esac

      if [[ -n "${DOCKER_TLS_VERIFY:-}" ]]; then
        err "warning: DOCKER_TLS_VERIFY is set, but traefik has no client" \
          "certificates: docker discovery will likely fail"
      fi
      ;;
    *)
      err "error: docker endpoint '${endpoint}' cannot be reached from a" \
        "container: pass a unix socket or a tcp address"
      return 1
      ;;
  esac

  err "Resolved docker endpoint: ${provider} (mount: ${socket})"
  write_env_file "${socket}" "${provider}"
}

main "$@"
