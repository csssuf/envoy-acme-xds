#!/bin/bash
# Integration test runner for envoy-acme-xds
#
# This script:
#   1. Generates test certificates (if needed)
#   2. Builds and starts all containers
#   3. Waits for services to be ready
#   4. Runs basic validation tests
#   5. Optionally keeps services running or tears them down

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="${SCRIPT_DIR}/.."
CERT_DIR="${PROJECT_DIR}/certificates"

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

log_info() { echo -e "${GREEN}[INFO]${NC} $1"; }
log_warn() { echo -e "${YELLOW}[WARN]${NC} $1"; }
log_error() { echo -e "${RED}[ERROR]${NC} $1"; }

# Parse arguments
KEEP_RUNNING=false
REBUILD=false
SYSTEMD_MODE=false
while [[ $# -gt 0 ]]; do
    case $1 in
        --keep|-k)
            KEEP_RUNNING=true
            shift
            ;;
        --rebuild|-r)
            REBUILD=true
            shift
            ;;
        --systemd|-s)
            SYSTEMD_MODE=true
            shift
            ;;
        --help|-h)
            echo "Usage: $0 [OPTIONS]"
            echo ""
            echo "Options:"
            echo "  --keep, -k     Keep containers running after tests"
            echo "  --rebuild, -r  Force rebuild of containers"
            echo "  --systemd, -s  Run systemd socket activation test"
            echo "  --help, -h     Show this help message"
            exit 0
            ;;
        *)
            log_error "Unknown option: $1"
            exit 1
            ;;
    esac
done

cd "${PROJECT_DIR}"

COMPOSE_FILES=(-f compose.yaml)
if [[ "${SYSTEMD_MODE}" == "true" ]]; then
    COMPOSE_FILES+=(-f compose.systemd.yaml)
fi

# Step 1: Generate certificates if needed
if [[ ! -f "${CERT_DIR}/pebble-ca.pem" ]]; then
    log_info "Generating test certificates..."
    "${SCRIPT_DIR}/generate-certs.sh"
else
    log_info "Certificates already exist, skipping generation"
fi

# Step 2: Build and start containers
log_info "Starting containers..."
BUILD_ARGS=""
if [[ "${REBUILD}" == "true" ]]; then
    BUILD_ARGS="--build"
fi

podman compose "${COMPOSE_FILES[@]}" up -d ${BUILD_ARGS}

# Step 3: Wait for services to be ready
log_info "Waiting for services to be ready..."

wait_for_service() {
    local name=$1
    local url=$2
    local max_attempts=${3:-30}
    local attempt=1

    while [[ $attempt -le $max_attempts ]]; do
        if curl -sf -k "${url}" > /dev/null 2>&1; then
            log_info "${name} is ready"
            return 0
        fi
        echo -n "."
        sleep 2
        ((attempt++))
    done

    log_error "${name} did not become ready in time"
    return 1
}

# Wait for Pebble ACME server
echo -n "Waiting for Pebble"
wait_for_service "Pebble" "https://localhost:14000/dir" 30

# Wait for Envoy admin interface
echo -n "Waiting for Envoy"
wait_for_service "Envoy Admin" "http://localhost:9901/ready" 60

# Step 4: Run validation tests
log_info "Running validation tests..."

TESTS_PASSED=0
TESTS_FAILED=0

run_test() {
    local name=$1
    local cmd=$2

    if eval "$cmd"; then
        log_info "PASS: ${name}"
        TESTS_PASSED=$((TESTS_PASSED + 1))
    else
        log_error "FAIL: ${name}"
        TESTS_FAILED=$((TESTS_FAILED + 1))
    fi
}

# Test: Pebble ACME directory is accessible
run_test "Pebble ACME directory" \
    'curl -sf -k https://localhost:14000/dir | grep -q "newAccount"'

# Test: Envoy admin interface
run_test "Envoy admin interface" \
    'curl -sf http://localhost:9901/ready | grep -q "LIVE"'

# Test: Envoy has listeners configured (from XDS)
run_test "Envoy has LDS listeners" \
    'curl -sf http://localhost:9901/config_dump | grep -q "http_listener"'

# Test: Envoy has CDS clusters configured (from XDS)
run_test "Envoy has CDS clusters" \
    'curl -sf http://localhost:9901/config_dump | grep -q "xds_cluster"'

# Test: Envoy has TCP proxy listener configured (from XDS)
run_test "Envoy has TCP proxy listener" \
    'curl -sf http://localhost:9901/config_dump | grep -q "tcp_listener"'

# Test: Envoy has TCP upstream cluster configured (from XDS)
run_test "Envoy has TCP upstream cluster" \
    'curl -sf http://localhost:9901/config_dump | grep -q "tcp_upstream"'

if [[ "${SYSTEMD_MODE}" == "true" ]]; then
    run_test "Systemd socket active" \
        'podman exec xds-server systemctl is-active envoy-acme-xds.socket | grep -q "active"'

    run_test "Systemd service active" \
        'podman exec xds-server systemctl is-active envoy-acme-xds.service | grep -q "active"'
fi

# Test: HTTP port is responding
run_test "Envoy HTTP port" \
    'curl -sf -o /dev/null -w "%{http_code}" http://localhost:8080/ 2>/dev/null | grep -qE "^(200|301|302|308)$"'

# Test: the dedicated api.example.com virtual host on the challenge port is live,
# so the api certificate checks below prove its challenge route was injected there
run_test "Dedicated ACME domain virtual host on HTTP port" \
    '[[ "$(curl -s -H "Host: api.example.com:5001" http://localhost:8080/ 2>/dev/null)" == "api-dedicated-vhost" ]]'

# Helpers for inspecting the certificate Envoy serves for a given SNI name.
# Prints the EC curve (prime256v1 / secp384r1) or nothing if no cert is served yet.
served_curve() {
    local sni=$1
    echo | openssl s_client -connect localhost:8443 -servername "${sni}" 2>/dev/null \
        | openssl x509 -noout -text 2>/dev/null \
        | sed -n 's/.*ASN1 OID: //p'
}

served_serial() {
    local sni=$1
    echo | openssl s_client -connect localhost:8443 -servername "${sni}" 2>/dev/null \
        | openssl x509 -noout -serial 2>/dev/null
}

# Poll until the certificate served for an SNI name uses the expected curve.
# Optional third arg: a serial that must NOT be the one served (i.e. must have been reissued).
wait_for_curve() {
    local sni=$1
    local expected=$2
    local old_serial=${3:-}
    local max_attempts=${4:-60}
    local attempt=1

    while [[ $attempt -le $max_attempts ]]; do
        if [[ "$(served_curve "${sni}")" == "${expected}" ]]; then
            local serial
            serial="$(served_serial "${sni}")"
            if [[ -z "${old_serial}" || "${serial}" != "${old_serial}" ]]; then
                return 0
            fi
        fi
        sleep 2
        ((attempt++))
    done
    return 1
}

# Test: certificates are issued with the configured key type
# (site-a and api use the default ecdsa-p256, site-b is configured ecdsa-p384)
run_test "site-a cert uses default P-256 key" \
    'wait_for_curve site-a.example.com prime256v1'
run_test "site-b cert uses configured P-384 key" \
    'wait_for_curve site-b.example.com secp384r1'
run_test "api cert uses default P-256 key" \
    'wait_for_curve api.example.com prime256v1'

# Test: changing key_type forces reissuance of an already-issued certificate.
# Restart xds-server on the same volume with site-a -> P-384 and site-b -> P-256.
# api is unchanged and must keep the same certificate (no needless reissue).
if [[ "${SYSTEMD_MODE}" != "true" ]]; then
    SITE_A_SERIAL="$(served_serial site-a.example.com || true)"
    SITE_B_SERIAL="$(served_serial site-b.example.com || true)"
    API_SERIAL="$(served_serial api.example.com || true)"

    SWITCH_CONFIG="$(mktemp)"
    sed -e 's/^  - name: site-a$/&\n    key_type: ecdsa-p384/' \
        -e 's/^    key_type: ecdsa-p384$/    key_type: ecdsa-p256/' \
        test/xds-config.yaml > "${SWITCH_CONFIG}"
    chmod 644 "${SWITCH_CONFIG}"

    log_info "Restarting xds-server with flipped key types..."
    TEST_XDS_CONFIG="${SWITCH_CONFIG}" \
        podman compose "${COMPOSE_FILES[@]}" up -d --no-deps --force-recreate xds-server

    run_test "site-a reissued with P-384 after key_type change" \
        'wait_for_curve site-a.example.com secp384r1 "${SITE_A_SERIAL}" 90'
    run_test "site-b reissued with P-256 after key_type change" \
        'wait_for_curve site-b.example.com prime256v1 "${SITE_B_SERIAL}" 90'
    run_test "api cert not reissued when key_type unchanged" \
        '[[ -n "${API_SERIAL}" && "$(served_serial api.example.com)" == "${API_SERIAL}" ]]'
fi

# Print summary
echo ""
log_info "Test Results: ${TESTS_PASSED} passed, ${TESTS_FAILED} failed"

# Step 5: Cleanup or keep running
if [[ "${KEEP_RUNNING}" == "true" ]]; then
    echo ""
    log_info "Containers are still running. Useful commands:"
    echo "  - View logs:     podman compose logs -f"
    echo "  - XDS logs:      podman compose logs -f xds-server"
    echo "  - Envoy logs:    podman compose logs -f envoy"
    echo "  - Pebble logs:   podman compose logs -f pebble"
    echo "  - Stop all:      podman compose down"
    echo ""
    echo "Endpoints:"
    echo "  - Envoy HTTP:    http://localhost:8080"
    echo "  - Envoy HTTPS:   https://localhost:8443"
    echo "  - Envoy Admin:   http://localhost:9901"
    echo "  - Pebble ACME:   https://localhost:14000/dir"
else
    log_info "Stopping containers..."
    podman compose "${COMPOSE_FILES[@]}" down
    rm -f "${SWITCH_CONFIG:-}"
fi

# Exit with appropriate code
if [[ ${TESTS_FAILED} -gt 0 ]]; then
    exit 1
fi
exit 0
