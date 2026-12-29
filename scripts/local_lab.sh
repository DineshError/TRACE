#!/usr/bin/env bash
# Start, check or stop the TRACE local lab: four deliberately outdated real servers
# with fictional bank pages, bound to 127.0.0.1 only (not reachable from outside
# this Codespace). Nothing here contacts the internet except Docker pulling images.
#   bash scripts/local_lab.sh up | status | down | add-dev | remove-dev
# add-dev starts a "forgotten" development server while monitoring runs, so the next
# monitoring scan reports a new shadow asset (remove-dev takes it away again).
#
# Safety guard: the lab runs deliberately vulnerable software, so it must never be
# reachable by anyone else. In GitHub Codespaces this script sets the lab ports to
# Private and stops the lab if any of them is Public. Grafana gets a random admin
# password on every start, so the well-known default login does not work.
set -euo pipefail
cd "$(dirname "$0")/.."
PAGES="$PWD/lab/local"
LAB=(trace-lab-www trace-lab-portal trace-lab-status trace-lab-uat trace-lab-dev)
PORTS=(18081 18082 18083 18084 18085)

stop_lab() { docker rm -f "${LAB[@]}" >/dev/null 2>&1 || true; }

status() {
  for p in "${PORTS[@]}"; do
    code=$(curl -s -o /dev/null -m 5 -w "%{http_code}" "http://127.0.0.1:$p/" || true)
    echo "127.0.0.1:$p -> HTTP ${code:-000}"
  done
}

# Returns 0 if every lab port is private (or not forwarded), 1 if any is public,
# 2 if visibility cannot be checked here.
check_ports() {
  [ "${CODESPACES:-}" = "true" ] && [ -n "${CODESPACE_NAME:-}" ] && command -v gh >/dev/null 2>&1 || return 2
  local public
  public=$(gh codespace ports -c "$CODESPACE_NAME" --json sourcePort,visibility \
             --jq '.[] | select(.visibility != "private") | .sourcePort' 2>/dev/null) || return 2
  for p in "${PORTS[@]}"; do
    if grep -qx "$p" <<<"$public"; then return 1; fi
  done
  return 0
}

make_private() {
  [ "${CODESPACES:-}" = "true" ] && [ -n "${CODESPACE_NAME:-}" ] && command -v gh >/dev/null 2>&1 || return 0
  local args=()
  for p in "${PORTS[@]}"; do args+=("$p:private"); done
  gh codespace ports visibility "${args[@]}" -c "$CODESPACE_NAME" >/dev/null 2>&1 || true
}

guard() {
  make_private
  set +e
  check_ports
  local rc=$?
  set -e
  case $rc in
    0) echo "Port check: lab ports are private (only you can open them)." ;;
    1) stop_lab
       echo "STOPPED: a lab port (18081-18084) is set to Public in the Codespaces Ports tab."
       echo "Set it back to Private (or stop forwarding it), then run: bash scripts/local_lab.sh up"
       exit 1 ;;
    *) echo "Port check: could not verify port visibility here. In the Ports tab keep 18081-18084 Private" ;;
  esac
}

case "${1:-up}" in
  up)
    stop_lab
    GF_PASS=$(head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n')
    # www: public website on Apache httpd 2.4.49
    docker run -d --name trace-lab-www -p 127.0.0.1:18081:80 \
      -v "$PAGES/www.html:/usr/local/apache2/htdocs/index.html:ro" httpd:2.4.49 >/dev/null
    # portal: NetBanking login on nginx 1.18.0
    # its page loads its own app.js (API calls, one undocumented) plus outside scripts; it publishes openapi.json
    docker run -d --name trace-lab-portal -p 127.0.0.1:18082:80 \
      -v "$PAGES/portal.html:/usr/share/nginx/html/index.html:ro" \
      -v "$PAGES/portal-app.js:/usr/share/nginx/html/app.js:ro" \
      -v "$PAGES/portal-openapi.json:/usr/share/nginx/html/openapi.json:ro" nginx:1.18.0 >/dev/null
    # status: a monitoring dashboard nobody listed in the inventory (Grafana 8.2.0)
    docker run -d --name trace-lab-status -p 127.0.0.1:18083:3000 \
      -e GF_SERVER_ROOT_URL=http://status.trace-lab.internal/ -e GF_ANALYTICS_REPORTING_ENABLED=false \
      -e GF_ANALYTICS_CHECK_FOR_UPDATES=false -e GF_SECURITY_ADMIN_PASSWORD="$GF_PASS" \
      -e GF_AUTH_ANONYMOUS_ENABLED=false grafana/grafana:8.2.0 >/dev/null
    # uat: a forgotten UAT copy of the login portal, also not in the inventory
    # the UAT copy also answers GraphQL introspection without login (a recorded answer, served as a file)
    docker run -d --name trace-lab-uat -p 127.0.0.1:18084:80 \
      -v "$PAGES/uat.html:/usr/share/nginx/html/index.html:ro" \
      -v "$PAGES/uat-graphql.json:/usr/share/nginx/html/graphql:ro" nginx:1.18.0 >/dev/null
    echo "Waiting for the lab to start (Grafana takes up to a minute)..."
    for _ in $(seq 1 30); do
      code=$(curl -s -o /dev/null -m 3 -w "%{http_code}" http://127.0.0.1:18083/login || true)
      [ "$code" = "200" ] && break
      sleep 3
    done
    status
    guard
    echo "Lab ready. Scan it with: python -m trace_easm scan --live scopes/local-lab.yaml"
    echo "Reminder: this is deliberately vulnerable software. Keep ports 18081-18084 Private and run"
    echo "'bash scripts/local_lab.sh down' when you finish."
    ;;
  add-dev)
    docker rm -f trace-lab-dev >/dev/null 2>&1 || true
    docker run -d --name trace-lab-dev -p 127.0.0.1:18085:80 \
      -v "$PAGES/dev.html:/usr/share/nginx/html/index.html:ro" nginx:1.18.0 >/dev/null
    guard
    echo "Started dev.trace-lab.internal (a forgotten development server). The next monitoring scan should alert on it."
    ;;
  remove-dev) docker rm -f trace-lab-dev >/dev/null 2>&1 || true; echo "dev.trace-lab.internal stopped." ;;
  status) status; guard ;;
  down) stop_lab; echo "Lab stopped and removed." ;;
  *) echo "usage: bash scripts/local_lab.sh up|status|down|add-dev|remove-dev"; exit 1 ;;
esac
