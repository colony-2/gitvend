#!/usr/bin/env bash
set -euo pipefail
umask 077

fixture=$(dirname "$(realpath "$0")")/sqlite-smoke.go
cd "$(dirname "$fixture")/../../../.."
[[ $(uname -s)/$(uname -m) == Linux/x86_64 ]] || { echo 'The staged provider requires native Linux/amd64.'; exit 1; }
work=$(mktemp -d /tmp/gitvend-smoke.XXXXXXXX)
server=
stop_server() {
    if [[ -n $server ]]; then
        kill "$server" 2>/dev/null || true
        wait "$server" 2>/dev/null || true
        server=
    fi
}
cleanup() {
    stop_server
    rm -rf "$work"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

provider="$work/jobdb-gitvend-secret-provider"
digest=5e680c87edb1330d1f59163a38e35bf6f45c23c81efaee13cb3182c29490762b
install -m 0500 -- "${1:?pass the staged provider}" "$provider"
verify_digest() {
    printf '%s  %s\n' "$digest" "$provider" | sha256sum --check --status || {
        echo 'Staged Gitvend provider SHA-256 mismatch.'
        exit 1
    }
}
verify_digest
printf 'Verified staged Linux/amd64 provider SHA-256: %s\n' "$digest"

export GOWORK=off GOENV=off GOFLAGS='' GOTOOLCHAIN=local GOOS=linux GOARCH=amd64 GOAMD64=v1 CGO_ENABLED=0
jobdb_version=v0.0.99-0.20261217045735-ebbc1121406f
jobdb_revision=ebbc1121406f8bc580919b46edac0e7b7117577c
jobdb_module=github.com/colony-2/jobdb
if ! go list -mod=readonly -m -json "$jobdb_module" 2>"$work/build.log" | node -e '
    const module = JSON.parse(require("node:fs").readFileSync(0, "utf8"));
    if (module.Version !== process.argv[1] || module.Replace) process.exit(1);
' "$jobdb_version" 2>>"$work/build.log"; then
    echo 'The wire probe requires the pinned JobDB module without a replacement.'
    exit 1
fi
if ! go mod download -json "$jobdb_module@$jobdb_version" >"$work/source.json" 2>"$work/build.log" ||
    ! jobdb_src=$(node -e '
        const module = require(process.argv[1]);
        if (module.Error || !module.Dir || module.Origin?.Hash !== process.argv[2]) process.exit(1);
        process.stdout.write(module.Dir);
    ' "$work/source.json" "$jobdb_revision" 2>>"$work/build.log"); then
    echo 'Could not verify the pinned JobDB module source revision.'
    exit 1
fi
jobdb="$work/jobdb"
probe="$work/wire-probe"
if ! (cd "$jobdb_src" && go build -mod=readonly -trimpath -o "$jobdb" ./cmd/jobdb) >"$work/build.log" 2>&1; then
    echo 'Failed to build the pinned JobDB CLI.'
    exit 1
fi
if ! go build -mod=readonly -trimpath -o "$probe" "$fixture" >"$work/build.log" 2>&1; then
    echo 'Failed to build the protocol v1 wire probe.'
    exit 1
fi
printf 'Built JobDB CLI from %s (%s)\n' "$jobdb_revision" "$jobdb_version"

mkdir "$work/home"
run_local() {
    env -i PATH="$PATH" HOME="$work/home" TMPDIR="$work" "$@"
}
run_local "$probe" keygen "$work"
participants=$(printf 'disposable empty test storage; no external participants' | sha256sum | cut -d' ' -f1)
if ! run_local "$jobdb" project installation initialize --database "$work/jobs.db" --participants-sha256 "$participants" >"$work/init.log" 2>&1; then
    echo 'Could not initialize fresh SQLite storage.'
    exit 1
fi
start_server() {
    env -i PATH="$PATH" HOME="$work/home" TMPDIR="$work" \
        "$jobdb" sqlite --listen 127.0.0.1:0 --db "$work/jobs.db" "$@" >"$work/server.log" 2>&1 &
    server=$!
    endpoint=
    for _ in {1..100}; do
        endpoint=$(sed -n 's/.*serving runtime API on \(http:\/\/127\.0\.0\.1:[0-9]*\).*/\1/p' "$work/server.log")
        if [[ -n $endpoint ]]; then return; fi
        if ! kill -0 "$server" 2>/dev/null; then break; fi
        sleep 0.1
    done
    echo 'JobDB did not start on loopback.'
    return 1
}
start_server
tenant=$(run_local "$probe" project "$endpoint")
stop_server
cat > "$work/providers.json" <<CONFIG
{"version":1,"providers":[
  {"id":"gitvend","type":"plugin","command":"$provider","args":["--config","$work/issuer.yaml"]},
  {"id":"wire-probe","type":"plugin","command":"$probe"}
]}
CONFIG
cat > "$work/issuer.yaml" <<CONFIG
issuer: jobdb
audience: gitvend
key_id: jobdb
signing_key_file: signing.key
tenants:
  "$tenant":
    base_permissions:
      - github.com/*:r
    target_permissions:
      - github.com/colony-2/*:rwc
CONFIG
if ! run_local "$provider" validate --config "$work/issuer.yaml" >"$work/provider.log" 2>&1; then
    echo 'Staged provider did not validate the disposable issuer config.'
    exit 1
fi
start_server --secret-providers-file "$work/providers.json"
printf 'Fresh SQLite listening on %s with the documented plugin registration\n' "$endpoint"
run_local "$probe" check "$endpoint" "$work/signing.pub" "$tenant"
stop_server
verify_digest
printf 'PASS exact-byte SQLite smoke; provider SHA-256 unchanged: %s\n' "$digest"
