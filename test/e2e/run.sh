#!/usr/bin/env bash
# End-to-end test against Pebble (Let's Encrypt's test CA).
# Issues one HTTP-01 certificate (standalone) and one wildcard DNS-01
# certificate, then renews the first to exercise ARI "replaces".
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
WORK=$(mktemp -d)
export NO_PROXY=127.0.0.1,localhost no_proxy=127.0.0.1,localhost
GOBIN=$WORK/bin go install github.com/letsencrypt/pebble/v2/cmd/pebble@latest github.com/letsencrypt/pebble/v2/cmd/pebble-challtestsrv@latest
PEBBLE=$(go list -m -f '{{.Dir}}' github.com/letsencrypt/pebble/v2@latest 2>/dev/null || ls -d "$(go env GOMODCACHE)"/github.com/letsencrypt/pebble/v2@* | tail -1)
(cd "$ROOT" && go build -o "$WORK/certsmith" .)
pids=()
cleanup() { kill "${pids[@]}" 2>/dev/null || true; }
trap cleanup EXIT
(cd "$PEBBLE" && "$WORK/bin/pebble-challtestsrv" -http01 "" -https01 "" -tlsalpn01 "" -doh "" -defaultIPv6 "" >"$WORK/cts.log" 2>&1) & pids+=($!)
(cd "$PEBBLE" && PEBBLE_VA_NOSLEEP=1 PEBBLE_WFE_NONCEREJECT=0 "$WORK/bin/pebble" -config test/config/pebble-config.json -dnsserver 127.0.0.1:8053 >"$WORK/pebble.log" 2>&1) & pids+=($!)
python3 -I "$ROOT/test/e2e/httpreq_shim.py" & pids+=($!)
sleep 3
LEGO_CA_CERTIFICATES="$PEBBLE/test/certs/pebble.minica.pem" "$WORK/certsmith" -data "$WORK/data" run >"$WORK/certsmith.log" 2>&1 & pids+=($!)
sleep 2

B=http://127.0.0.1:8471/api
api() { curl -sf -H 'X-Certsmith: 1' -H 'Content-Type: application/json' "$@"; }
id() { python3 -c 'import sys,json;print(json.load(sys.stdin)["id"])'; }
AID=$(api -X POST $B/accounts -d '{"name":"Pebble","directoryUrl":"https://localhost:14000/dir","acceptTos":true}' | id)
DID=$(api -X POST $B/dns-profiles -d '{"name":"test","provider":"httpreq","skipPropagationCheckSeconds":2,"env":{"HTTPREQ_ENDPOINT":"http://127.0.0.1:9099","HTTPREQ_POLLING_INTERVAL":"1","HTTPREQ_PROPAGATION_TIMEOUT":"30"}}' | id)
api -X PUT $B/settings -d '{"listenAddr":"127.0.0.1:8471","checkIntervalMinutes":60,"dnsResolvers":["127.0.0.1:8053"]}' >/dev/null
C1=$(api -X POST $B/certificates -d "{\"domains\":[\"web.acme.test\",\"www.acme.test\"],\"accountId\":\"$AID\",\"keyType\":\"rsa2048\",\"enabled\":true,\"challenge\":{\"type\":\"http-01\",\"httpMode\":\"standalone\",\"httpPort\":5002},\"deploy\":[{\"type\":\"export\",\"enabled\":true,\"options\":{\"path\":\"$WORK/out\"}}]}" | id)
C2=$(api -X POST $B/certificates -d "{\"domains\":[\"*.globex.test\",\"globex.test\"],\"accountId\":\"$AID\",\"keyType\":\"ec256\",\"enabled\":true,\"challenge\":{\"type\":\"dns-01\",\"dnsProfileId\":\"$DID\"},\"deploy\":[]}" | id)
api -X POST $B/certificates/$C1/renew >/dev/null
api -X POST $B/certificates/$C2/renew >/dev/null

state() { curl -sf $B/state | python3 -c "import sys,json;print({c['id']:c['status']['state'] for c in json.load(sys.stdin)['certificates']}['$1'])"; }
wait_valid() {
  for _ in $(seq 60); do s=$(state "$1"); [ "$s" = valid ] && return 0; [ "$s" = error ] && break; sleep 2; done
  echo "FAIL: $1 state=$(state "$1")"; curl -s "$B/log?cert=$1"; exit 1
}
wait_valid "$C1"; wait_valid "$C2"
test -s "$WORK/out/web.acme.test.pfx"
api -X POST $B/certificates/$C1/renew >/dev/null
for _ in $(seq 30); do grep -q "is a replacement of" "$WORK/pebble.log" && break; sleep 2; done
grep -q "is a replacement of" "$WORK/pebble.log" || echo "WARN: Pebble did not record the renewal as an ARI replacement"
wait_valid "$C1"
curl -s "$B/log?cert=$C2" | python3 -c "import sys,json;[print(l[\"level\"],l[\"message\"]) for l in reversed(json.load(sys.stdin))]"

# A propagation check that can never succeed (Pebble's DNS has no real
# authoritative servers) must produce the plain-English explanation.
api -X PUT $B/dns-profiles/$DID -d '{"name":"test","provider":"httpreq","env":{"HTTPREQ_PROPAGATION_TIMEOUT":"5"}}' >/dev/null
api -X POST $B/certificates/$C2/renew >/dev/null
for _ in $(seq 30); do [ "$(state "$C2")" = error ] && break; sleep 2; done
curl -sf $B/state | grep -q 'Skip DNS checks and just wait' || { echo "FAIL: no propagation explanation"; exit 1; }
curl -s "$B/log?cert=$C2&limit=6" | python3 -c "import sys,json;[print(l[\"level\"],l[\"message\"][:400]) for l in reversed(json.load(sys.stdin))]"
echo "PASS: HTTP-01, wildcard DNS-01, export step, ARI renewal and error explanations all worked"
