#!/usr/bin/env bash
# ============================================================================
# Sub-Aggregator Panel Manager
# A menu-driven installer/manager that automates every manual step and
# gotcha discovered while deploying this project (Apache/Nginx conflicts,
# Docker Nginx + Apache 8080 dual-layer architecture, CGO builds,
# PasarGuard auto-config, backup cleanup, security hardening, etc).
#
# Usage:
#   sudo bash panel-manager.sh
# ============================================================================

set -uo pipefail

# ---------------------------------------------------------------------------
# Constants / paths
# ---------------------------------------------------------------------------
INSTALL_DIR="/opt/sub_aggregator"
BUILD_DIR="/opt/sub_aggregator_go"
BIN_PATH="${INSTALL_DIR}/sub_aggregator_go_bin"
SERVICE_NAME="sub_aggregator_go"
SERVICE_FILE="/etc/systemd/system/${SERVICE_NAME}.service"
OVERRIDE_DIR="/etc/systemd/system/${SERVICE_NAME}.service.d"
OVERRIDE_FILE="${OVERRIDE_DIR}/override.conf"
REAL_IP_DROPIN="${OVERRIDE_DIR}/10-ip-source.conf"
SOCKET_PATH="/run/sub_aggregator/aggregator.sock"
STATE_FILE="${INSTALL_DIR}/panel-manager.state"
GH_REPO_DEFAULT="${SUB_AGG_GH_REPO:-MrVups/Agora}"
DOMAIN_MANAGER_BIN="/usr/local/sbin/agora-domain"
LAST_DOMAIN_FILE="/run/agora-last-domain"

# Colors
if [ -t 1 ]; then
  C_RESET="\033[0m"; C_BOLD="\033[1m"; C_GREEN="\033[32m"; C_YELLOW="\033[33m"; C_RED="\033[31m"; C_CYAN="\033[36m"
else
  C_RESET=""; C_BOLD=""; C_GREEN=""; C_YELLOW=""; C_RED=""; C_CYAN=""
fi

info()  { echo -e "${C_CYAN}[INFO]${C_RESET} $*" >&2; }
ok()    { echo -e "${C_GREEN}[OK]${C_RESET} $*" >&2; }
warn()  { echo -e "${C_YELLOW}[WARN]${C_RESET} $*" >&2; }
err()   { echo -e "${C_RED}[ERROR]${C_RESET} $*" >&2; }
step()  { echo -e "\n${C_BOLD}== $* ==${C_RESET}" >&2; }

require_root() {
  if [ "$(id -u)" -ne 0 ]; then
    err "This script must be run as root (use: sudo bash panel-manager.sh)"
    exit 1
  fi
}

ask() {
  local prompt="$1" default="${2:-}" varname="$3"
  local answer=""
  if [ -n "$default" ]; then
    read -rp "$prompt [$default]: " answer < /dev/tty || true
    answer="${answer:-$default}"
  else
    read -rp "$prompt: " answer < /dev/tty || true
  fi
  printf -v "$varname" '%s' "$answer"
}

ask_secret() {
  local prompt="$1" varname="$3"
  local answer=""
  read -rsp "$prompt: " answer < /dev/tty || true
  echo "" > /dev/tty
  printf -v "$varname" '%s' "$answer"
}

confirm() {
  local prompt="$1" answer=""
  read -rp "$prompt [y/N]: " answer < /dev/tty || true
  [[ "$answer" =~ ^[Yy]$ ]]
}

save_state() {
  mkdir -p "$INSTALL_DIR"
  touch "$STATE_FILE"
  local key="$1" value="$2"
  grep -v "^${key}=" "$STATE_FILE" > "${STATE_FILE}.tmp" 2>/dev/null || true
  echo "${key}=${value}" >> "${STATE_FILE}.tmp"
  mv "${STATE_FILE}.tmp" "$STATE_FILE"
}

load_state() {
  local key="$1" default="${2:-}"
  if [ -f "$STATE_FILE" ]; then
    local v
    v=$(grep "^${key}=" "$STATE_FILE" 2>/dev/null | tail -1 | cut -d= -f2-)
    echo "${v:-$default}"
  else
    echo "$default"
  fi
}

sync_state_from_existing_install() {
  if [ -z "$(load_state panel_type)" ]; then
    local merged_env
    merged_env=$(systemctl show "$SERVICE_NAME" -p Environment --value 2>/dev/null)
    if [ -n "$merged_env" ]; then
      local pt pg_port pg_path pg_scheme
      pt=$(echo "$merged_env" | grep -oE 'PANEL_TYPE=[a-zA-Z]+' | head -1 | cut -d= -f2)
      [ -n "$pt" ] && save_state "panel_type" "$pt"
      pg_port=$(echo "$merged_env" | grep -oE 'PASARGUARD_PORT=[0-9]+' | head -1 | cut -d= -f2)
      [ -n "$pg_port" ] && save_state "pg_port" "$pg_port"
      pg_path=$(echo "$merged_env" | grep -oE 'PASARGUARD_SUB_PATH=[^ "]+' | head -1 | cut -d= -f2)
      [ -n "$pg_path" ] && save_state "pg_path" "$(echo "$pg_path" | tr -d '/')"
      pg_scheme=$(echo "$merged_env" | grep -oE 'PASARGUARD_SCHEME=[a-z]+' | head -1 | cut -d= -f2)
      [ -n "$pg_scheme" ] && save_state "pg_scheme" "$pg_scheme"
    fi
  fi
  if [ -z "$(load_state domain)" ]; then
    local vhost_file found_domain
    vhost_file=$(grep -rl "unix:${SOCKET_PATH}" /etc/apache2/sites-enabled/*.conf 2>/dev/null | head -1)
    if [ -n "$vhost_file" ]; then
      found_domain=$(grep -oE "ServerName\s+\S+" "$vhost_file" | head -1 | awk '{print $2}')
      [ -n "$found_domain" ] && save_state "domain" "$found_domain"
    fi
  fi
}

pause() {
  read -rp "Press Enter to continue..." _ < /dev/tty || true
}

# ---------------------------------------------------------------------------
# Architecture detection & agora-domain integration
# ---------------------------------------------------------------------------

detect_proxy_mode() {
  # Returns:
  #   "docker_nginx"  -> Dual-layer: faoxima-nginx-1 (80/443) + Apache (8080)
  #   "apache_direct" -> Single-layer: Apache directly on 80/443
  #   "conflict"      -> Unrecognized process holding 80/443
  local has_docker_nginx=0
  if command -v docker >/dev/null 2>&1 && docker ps --format '{{.Names}}' 2>/dev/null | grep -qx "faoxima-nginx-1"; then
    has_docker_nginx=1
  elif [ -d "/opt/faoxima/nginx/conf.d" ]; then
    has_docker_nginx=1
  fi

  if [ "$has_docker_nginx" -eq 1 ]; then
    echo "docker_nginx"
    return 0
  fi

  # Check if something other than apache2 is holding port 80 or 443
  local port_holders
  port_holders=$(ss -ltnp 2>/dev/null | grep -E ':(80|443)\b' | grep -v 'apache2' || true)
  if [ -n "$port_holders" ]; then
    echo "conflict"
    return 0
  fi

  echo "apache_direct"
}

ensure_domain_manager() {
  if [ -x "$DOMAIN_MANAGER_BIN" ]; then
    return 0
  fi
  local gh_repo
  gh_repo=$(load_state "gh_repo" "$GH_REPO_DEFAULT")
  info "Installing agora-domain helper from GitHub (${gh_repo})..."
  if curl -fSL -o "${DOMAIN_MANAGER_BIN}.tmp" \
    "https://raw.githubusercontent.com/${gh_repo}/main/domain-manager.sh"; then
    sed -i 's/\r$//' "${DOMAIN_MANAGER_BIN}.tmp"
    chmod +x "${DOMAIN_MANAGER_BIN}.tmp"
    mv -f "${DOMAIN_MANAGER_BIN}.tmp" "$DOMAIN_MANAGER_BIN"
    ok "Installed $DOMAIN_MANAGER_BIN"
    return 0
  else
    rm -f "${DOMAIN_MANAGER_BIN}.tmp"
    err "Could not download domain-manager.sh from GitHub."
    return 1
  fi
}

ensure_real_ip_dropin() {
  mkdir -p "$OVERRIDE_DIR"
  if [ ! -f "$REAL_IP_DROPIN" ] || ! grep -q 'SUB_AGG_IP_SOURCE=real_ip' "$REAL_IP_DROPIN" 2>/dev/null; then
    cat > "$REAL_IP_DROPIN" << 'EOF'
[Service]
Environment="SUB_AGG_IP_SOURCE=real_ip"
EOF
    systemctl daemon-reload
    ok "Enabled SUB_AGG_IP_SOURCE=real_ip in $REAL_IP_DROPIN"
  fi
}

# ---------------------------------------------------------------------------
# Detection helpers
# ---------------------------------------------------------------------------

detect_ram_mb() {
  awk '/MemTotal/ {printf "%d", $2/1024}' /proc/meminfo 2>/dev/null || echo "0"
}

check_ram_and_offer_swap() {
  local ram_mb
  ram_mb=$(detect_ram_mb)
  info "Detected RAM: ${ram_mb} MB"
  if [ "$ram_mb" -lt 900 ]; then
    warn "This server has less than 900MB RAM."
    warn "STRONGLY RECOMMENDED: use the prebuilt-binary install method."
    if ! swapon --show | grep -q .; then
      if confirm "No swap detected. Add a 1GB swap file now (safer for any local build)?"; then
        fallocate -l 1G /swapfile && chmod 600 /swapfile && mkswap /swapfile && swapon /swapfile
        echo "/swapfile none swap sw 0 0" >> /etc/fstab
        ok "Swap file added and enabled."
      fi
    else
      ok "Swap already present."
    fi
  fi
}

check_go_toolchain() {
  if command -v go >/dev/null 2>&1; then
    ok "Go toolchain found: $(go version)"
    return 0
  fi
  return 1
}

install_go_toolchain() {
  step "Installing Go toolchain"
  local arch tarball
  arch=$(uname -m)
  case "$arch" in
    x86_64) tarball="go1.22.5.linux-amd64.tar.gz" ;;
    aarch64|arm64) tarball="go1.22.5.linux-arm64.tar.gz" ;;
    *) err "Unsupported architecture: $arch"; return 1 ;;
  esac
  curl -fsSL "https://go.dev/dl/${tarball}" -o /tmp/go.tar.gz
  rm -rf /usr/local/go
  tar -C /usr/local -xzf /tmp/go.tar.gz
  if ! grep -q "/usr/local/go/bin" ~/.bashrc 2>/dev/null; then
    echo 'export PATH=$PATH:/usr/local/go/bin' >> ~/.bashrc
  fi
  export PATH=$PATH:/usr/local/go/bin
  ok "Go installed: $(go version)"
}

check_build_essential() {
  if command -v gcc >/dev/null 2>&1; then
    ok "gcc found: $(gcc --version | head -1)"
    return 0
  fi
  warn "No C compiler found. This project needs CGO (for SQLite) to work correctly."
  if confirm "Install build-essential (gcc) now?"; then
    apt-get update -y && apt-get install -y build-essential
    ok "build-essential installed."
  else
    err "Cannot proceed with a local build without a C compiler."
    return 1
  fi
}

detect_web_server_conflicts() {
  step "Checking web server architecture & port conflicts"
  local mode
  mode=$(detect_proxy_mode)

  if [ "$mode" = "docker_nginx" ]; then
    ok "Detected dual-layer architecture: Docker Nginx (80/443) + Apache Backend (8080)."
    if systemctl is-active --quiet apache2; then
      ok "Apache2 backend is active."
    else
      warn "Apache2 is not active. Make sure it is configured on 127.0.0.1:8080 & 172.17.0.1:8080."
    fi
    a2enmod proxy proxy_http headers ssl rewrite >/dev/null 2>&1 || true
    return 0
  fi

  if [ "$mode" = "conflict" ]; then
    local apache_active nginx_active
    apache_active=$(systemctl is-active apache2 2>/dev/null || echo "inactive")
    nginx_active=$(systemctl is-active nginx 2>/dev/null || echo "inactive")
    if [ "$apache_active" = "active" ] && [ "$nginx_active" = "active" ]; then
      warn "BOTH host Apache and host Nginx are running. Only one can bind to port 443."
      if confirm "Disable and stop host Nginx now? (Apache will be used for this panel)"; then
        systemctl stop nginx
        systemctl disable nginx
        ok "Host Nginx stopped and disabled."
        a2enmod proxy proxy_http ssl >/dev/null 2>&1 || true
        return 0
      fi
    fi
    err "Port 80/443 is currently occupied by another process (not Apache and not faoxima-nginx-1):"
    ss -ltnp 2>/dev/null | grep -E ':(80|443)\b' >&2 || true
    err "Resolve this port conflict before continuing."
    return 1
  fi

  # apache_direct mode
  if ! systemctl is-active --quiet apache2; then
    warn "Apache is not active. Attempting to start/enable it."
    systemctl enable --now apache2 2>/dev/null || {
      err "Could not start Apache. Install it first: apt-get install -y apache2"
      return 1
    }
  fi
  a2enmod proxy proxy_http ssl >/dev/null 2>&1 || true
  ok "Detected single-layer Apache architecture (80/443)."
  return 0
}

detect_public_ip() {
  local ipv4 ipv6
  ipv4=$(curl -4 -s --max-time 5 ifconfig.me 2>/dev/null || echo "")
  ipv6=$(curl -6 -s --max-time 5 ifconfig.me 2>/dev/null || echo "")
  info "Detected public IPv4: ${ipv4:-none}"
  info "Detected public IPv6: ${ipv6:-none}"
  echo "$ipv4"
}

detect_panel_type() {
  step "Detecting panel type (x-ui vs PasarGuard)"
  if [ -f /etc/x-ui/x-ui.db ]; then
    ok "Found /etc/x-ui/x-ui.db -> panel type: xui"
    echo "xui"
    return
  fi
  if command -v docker >/dev/null 2>&1; then
    if docker ps --format '{{.Names}}' 2>/dev/null | grep -qi pasarguard; then
      ok "Found a running PasarGuard Docker container -> panel type: pasarguard"
      echo "pasarguard"
      return
    fi
  fi
  warn "Could not auto-detect the panel type."
  local choice
  ask "Enter panel type manually (xui/pasarguard)" "xui" choice
  echo "$choice"
}

find_pasarguard_env() {
  local candidates=(/opt/pasarguard/.env /var/lib/pasarguard/.env)
  for c in "${candidates[@]}"; do
    if [ -f "$c" ]; then echo "$c"; return; fi
  done
  find / -maxdepth 5 -iname ".env" 2>/dev/null | xargs grep -l "SUBSCRIPTION\|UVICORN\|SQLALCHEMY" 2>/dev/null | head -1
}

parse_pasarguard_env() {
  local env_file="$1"
  local port path scheme
  port=$(grep -E "^UVICORN_PORT" "$env_file" 2>/dev/null | head -1 | sed -E 's/.*=\s*"?([0-9]+)"?.*/\1/')
  path=$(grep -E "^(XRAY_SUBSCRIPTION_PATH|SUBSCRIPTION_PATH)" "$env_file" 2>/dev/null | grep -v "^#" | head -1 | sed -E 's/.*=\s*"?([^"]*)"?.*/\1/')
  if grep -qE "^UVICORN_SSL_CERTFILE" "$env_file" 2>/dev/null && ! grep -qE "^#\s*UVICORN_SSL_CERTFILE" "$env_file" 2>/dev/null; then
    scheme="https"
  else
    scheme="http"
  fi
  echo "${port:-8000}|${path:-sub}|${scheme}"
}

find_faoxima_config() {
  find /var/www -maxdepth 4 -iname "config.php" 2>/dev/null \
    | xargs grep -l "usernamedb\|passworddb" 2>/dev/null | head -1
}

parse_faoxima_config() {
  local cfg="$1"
  local user pass db
  user=$(grep -oE "\\\$usernamedb\s*=\s*'[^']*'" "$cfg" | sed -E "s/.*=\s*'([^']*)'/\1/")
  pass=$(grep -oE "\\\$passworddb\s*=\s*'[^']*'" "$cfg" | sed -E "s/.*=\s*'([^']*)'/\1/")
  db=$(grep -oE "\\\$dbname\s*=\s*'[^']*'" "$cfg" | sed -E "s/.*=\s*'([^']*)'/\1/")
  echo "${user}|${pass}|${db}"
}

# ---------------------------------------------------------------------------
# Binary install (atomic .new swap to prevent curl: (23) on running binary)
# ---------------------------------------------------------------------------

install_binary_prebuilt() {
  step "Installing prebuilt binary from GitHub Releases (recommended)"
  local gh_repo
  gh_repo=$(load_state "gh_repo" "$GH_REPO_DEFAULT")
  if [ -z "${SUB_AGG_GH_REPO:-}" ]; then
    ask "GitHub repo (user/repo) to pull releases from" "$gh_repo" gh_repo
  else
    gh_repo="${SUB_AGG_GH_REPO}"
  fi
  save_state "gh_repo" "$gh_repo"

  local arch asset
  arch=$(uname -m)
  case "$arch" in
    x86_64) asset="sub_aggregator_go_linux_amd64" ;;
    aarch64|arm64) asset="sub_aggregator_go_linux_arm64" ;;
    *) err "Unsupported architecture: $arch"; return 1 ;;
  esac

  local url
  url=$(curl -fsSL "https://api.github.com/repos/${gh_repo}/releases/latest" \
    | grep "browser_download_url" | grep "$asset" | cut -d '"' -f 4)

  if [ -z "$url" ]; then
    err "Could not find a release asset for ${asset} in ${gh_repo}."
    return 1
  fi

  mkdir -p "$INSTALL_DIR"
  local tmp_bin="${BIN_PATH}.new"
  info "Downloading to temporary file: $url"
  if ! curl -fSL "$url" -o "$tmp_bin"; then
    rm -f "$tmp_bin"
    err "Download failed."
    return 1
  fi
  chmod +x "$tmp_bin"

  if ! "$tmp_bin" version >/dev/null 2>&1; then
    err "The downloaded binary failed to run on this system (possible glibc mismatch)."
    rm -f "$tmp_bin"
    return 1
  fi

  local was_active=0
  if systemctl is-active --quiet "$SERVICE_NAME" 2>/dev/null; then
    was_active=1
    systemctl stop "$SERVICE_NAME"
  fi

  mv -f "$tmp_bin" "$BIN_PATH"

  if [ "$was_active" -eq 1 ]; then
    systemctl start "$SERVICE_NAME"
  fi
  ok "Binary installed and verified runnable at $BIN_PATH ($("$BIN_PATH" version 2>/dev/null || true))"
}

install_binary_from_source() {
  step "Building from source locally"
  check_ram_and_offer_swap
  if ! check_go_toolchain; then
    if confirm "Go toolchain not found. Install it now?"; then
      install_go_toolchain
    else
      err "Cannot build without Go."
      return 1
    fi
  fi
  if ! check_build_essential; then
    return 1
  fi

  mkdir -p "$BUILD_DIR"
  if [ ! -f "$BUILD_DIR/main.go" ]; then
    err "main.go not found in $BUILD_DIR."
    return 1
  fi

  export PATH=$PATH:/usr/local/go/bin
  cd "$BUILD_DIR" || return 1
  info "Downloading Go module dependencies..."
  go mod download
  info "Building multi-file package with CGO_ENABLED=1..."
  CGO_ENABLED=1 go build -o sub_aggregator_go_bin.new . || {
    err "Build failed. See the error above."
    return 1
  }

  local filetype
  filetype=$(file sub_aggregator_go_bin.new)
  if ! echo "$filetype" | grep -q "dynamically linked"; then
    err "Build succeeded but the binary is NOT dynamically linked (CGO disabled)."
    rm -f sub_aggregator_go_bin.new
    return 1
  fi

  mkdir -p "$INSTALL_DIR"
  local was_active=0
  if systemctl is-active --quiet "$SERVICE_NAME" 2>/dev/null; then
    was_active=1
    systemctl stop "$SERVICE_NAME"
  fi
  mv -f sub_aggregator_go_bin.new "$BIN_PATH"
  if [ "$was_active" -eq 1 ]; then
    systemctl start "$SERVICE_NAME"
  fi
  ok "Binary built and installed at $BIN_PATH"
}

# ---------------------------------------------------------------------------
# Systemd service generation
# ---------------------------------------------------------------------------

write_systemd_unit() {
  step "Writing systemd service"
  mkdir -p "$INSTALL_DIR"
  cat > "$SERVICE_FILE" << EOF
[Unit]
Description=Go Sub-Aggregator Service
After=network-online.target mysql.service x-ui.service docker.service
Wants=network-online.target

[Service]
Type=simple
User=root
WorkingDirectory=${INSTALL_DIR}
ExecStart=${BIN_PATH}
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload
  ok "Service file written to $SERVICE_FILE"
}

write_env_override() {
  mkdir -p "$OVERRIDE_DIR"
  cat > "$OVERRIDE_FILE" << EOF
[Service]
$(for line in "$@"; do echo "$line"; done)
EOF
  systemctl daemon-reload
  ok "Environment written to $OVERRIDE_FILE"
}

restart_service() {
  systemctl restart "$SERVICE_NAME"
  sleep 1
  systemctl status "$SERVICE_NAME" --no-pager -l | head -12
}

# ---------------------------------------------------------------------------
# Apache vhost generation (Single-layer servers only)
# ---------------------------------------------------------------------------

setup_domain_and_cert() {
  step "Domain and SSL certificate (Single-layer Apache)"
  local domain
  domain=$(load_state "domain" "")
  ask "Domain for this aggregator panel (e.g. sub.example.com)" "$domain" domain
  save_state "domain" "$domain"

  local public_ip
  public_ip=$(detect_public_ip)
  warn "Make sure a DNS A record for '$domain' points to: ${public_ip:-<check manually>}"
  warn "If you use Cloudflare, keep the DNS record 'DNS only' (grey cloud)."
  if ! confirm "Has the DNS record been created and had time to propagate?"; then
    warn "Set up DNS first, then re-run this step."
    return 1
  fi

  if [ -d "/etc/letsencrypt/live/${domain}" ]; then
    ok "A certificate for $domain already exists, skipping issuance."
  else
    if ! command -v certbot >/dev/null 2>&1; then
      info "Installing certbot..."
      apt-get update -y && apt-get install -y certbot python3-certbot-apache
    fi
    certbot certonly --apache -d "$domain" --non-interactive --agree-tos -m "admin@${domain}" --register-unsafely-without-email >&2 || \
      certbot certonly --apache -d "$domain" >&2 || {
        err "Certificate issuance failed."
        return 1
      }
    ok "Certificate issued for $domain."
  fi
  echo "$domain"
}

write_apache_vhost() {
  local domain="$1"
  step "Writing Apache vhost for $domain"

  local old_confs
  old_confs=$(grep -rl "ServerName ${domain}" /etc/apache2/sites-enabled/ 2>/dev/null || true)
  if [ -n "$old_confs" ]; then
    warn "Found existing vhost file(s) referencing $domain — disabling them first:"
    for f in $old_confs; do
      local site_name
      site_name=$(basename "$f" .conf)
      echo "  - $site_name"
      a2dissite "$site_name" >/dev/null 2>&1 || true
    done
  fi

  cat > "/etc/apache2/sites-available/sub-aggregator-${domain}.conf" << EOF
<VirtualHost *:443>
    ServerName ${domain}

    SSLEngine on
    SSLCertificateFile /etc/letsencrypt/live/${domain}/fullchain.pem
    SSLCertificateKeyFile /etc/letsencrypt/live/${domain}/privkey.pem

    ProxyPreserveHost On
    ProxyPass / unix:${SOCKET_PATH}|http://localhost/
    ProxyPassReverse / unix:${SOCKET_PATH}|http://localhost/
</VirtualHost>
EOF
  a2ensite "sub-aggregator-${domain}" >/dev/null 2>&1
  if apache2ctl configtest 2>&1 | grep -q "Syntax OK"; then
    systemctl reload apache2
    ok "Apache vhost enabled and reloaded."
  else
    err "Apache config test failed. Not reloading. Run 'apache2ctl configtest' to see why."
    return 1
  fi

  if [[ "$domain" =~ ^[a-zA-Z0-9.-]+$ ]]; then
    if ! grep -rq "^ServerName" /etc/apache2/apache2.conf /etc/apache2/conf-enabled/*.conf 2>/dev/null; then
      echo "ServerName ${domain}" > /etc/apache2/conf-available/global-servername.conf
      a2enconf global-servername >/dev/null 2>&1
      if apache2ctl configtest 2>&1 | grep -q "Syntax OK"; then
        systemctl reload apache2
      else
        a2disconf global-servername >/dev/null 2>&1
        rm -f /etc/apache2/conf-available/global-servername.conf
        systemctl reload apache2
      fi
    fi
  fi
}

# ---------------------------------------------------------------------------
# PasarGuard-specific automation
# ---------------------------------------------------------------------------

ensure_pasarguard_backup_cleanup() {
  local backup_dir="/opt/pasarguard/backup"
  local cron_tag="# agora-pasarguard-backup-cleanup"
  local cron_line="0 0 * * * [ -d ${backup_dir} ] && find ${backup_dir} -maxdepth 1 -type f -name '*.zip' -mtime +7 -delete ${cron_tag}"

  if ! command -v crontab >/dev/null 2>&1; then
    warn "crontab command not found; skipping PasarGuard backup cleanup cron."
    return 0
  fi

  if [ ! -d "/opt/pasarguard" ] && [ ! -d "$backup_dir" ]; then
    info "PasarGuard directory (/opt/pasarguard) not found; skipping backup cleanup cron."
    return 0
  fi

  local current_cron
  current_cron=$(crontab -l 2>/dev/null || true)

  if echo "$current_cron" | grep -qE "find[[:space:]]+${backup_dir}.*-mtime"; then
    ok "PasarGuard backup cleanup cron already exists; skipping."
    return 0
  fi

  local tmp_cron
  tmp_cron=$(mktemp)
  if [ -n "$current_cron" ]; then
    printf '%s\n' "$current_cron" > "$tmp_cron"
  fi
  printf '%s\n' "$cron_line" >> "$tmp_cron"

  if crontab "$tmp_cron"; then
    ok "Added daily cron job to clean PasarGuard backups older than 7 days (${backup_dir})."
  else
    warn "Could not install PasarGuard backup cleanup cron."
  fi
  rm -f "$tmp_cron"
}

pasarguard_get_token() {
  local pg_port="$1" pg_scheme="$2" user="$3" pass="$4"
  curl -s -X POST "${pg_scheme}://127.0.0.1:${pg_port}/api/admin/token" \
    -d "username=${user}&password=${pass}" \
    | python3 -c "import sys,json;print(json.load(sys.stdin).get('access_token',''))" 2>/dev/null
}

configure_pasarguard_url_prefix() {
  step "Configuring PasarGuard subscription.url_prefix"
  local domain pg_port pg_scheme
  domain=$(load_state "domain" "")
  pg_port=$(load_state "pg_port" "8000")
  pg_scheme=$(load_state "pg_scheme" "http")

  if [ -z "$domain" ]; then
    warn "No domain saved yet. Run 'Install' first."
    return 1
  fi

  local pg_user pg_pass
  ask "PasarGuard admin username" "$(load_state pg_admin_user)" pg_user
  ask_secret "PasarGuard admin password" "" pg_pass

  local token
  token=$(pasarguard_get_token "$pg_port" "$pg_scheme" "$pg_user" "$pg_pass")
  if [ -z "$token" ]; then
    err "Login failed. Check the username/password and that PasarGuard is running on port ${pg_port}."
    return 1
  fi
  ok "Logged in to PasarGuard API."

  local current_settings new_settings
  current_settings=$(curl -s "${pg_scheme}://127.0.0.1:${pg_port}/api/settings" -H "Authorization: Bearer $token")
  new_settings=$(CURRENT_SETTINGS="$current_settings" NEW_URL_PREFIX="https://${domain}" python3 << 'PYEOF' 2>/dev/null
import json, os
data = json.loads(os.environ["CURRENT_SETTINGS"])
data.setdefault("subscription", {})["url_prefix"] = os.environ["NEW_URL_PREFIX"]
print(json.dumps(data))
PYEOF
)

  if [ -z "$new_settings" ]; then
    err "Could not parse/modify settings JSON automatically."
    warn "Please set it manually: PasarGuard Dashboard -> Settings -> Subscription -> URL Prefix = https://${domain}"
    return 1
  fi

  local put_result
  put_result=$(curl -s -o /dev/null -w "%{http_code}" -X PUT "${pg_scheme}://127.0.0.1:${pg_port}/api/settings" \
    -H "Authorization: Bearer $token" -H "Content-Type: application/json" \
    -d "$new_settings")

  if [ "$put_result" = "200" ] || [ "$put_result" = "204" ]; then
    ok "PasarGuard subscription.url_prefix set to https://${domain}"
  else
    err "API update returned HTTP $put_result."
    warn "Please set it manually: PasarGuard Dashboard -> Settings -> Subscription -> URL Prefix = https://${domain}"
  fi

  save_state "pg_admin_user" "$pg_user"
}

install_flow_pasarguard() {
  local env_file parsed pg_port pg_path pg_scheme
  env_file=$(find_pasarguard_env)
  if [ -n "$env_file" ]; then
    ok "Found PasarGuard config at: $env_file"
    parsed=$(parse_pasarguard_env "$env_file")
    pg_port=$(echo "$parsed" | cut -d'|' -f1)
    pg_path=$(echo "$parsed" | cut -d'|' -f2)
    pg_scheme=$(echo "$parsed" | cut -d'|' -f3)
    info "Detected: port=$pg_port path=$pg_path scheme=$pg_scheme"
  else
    warn "Could not auto-locate PasarGuard's .env file."
    ask "PasarGuard UVICORN_PORT" "8000" pg_port
    ask "PasarGuard subscription path (without slashes)" "sub" pg_path
    ask "PasarGuard internal scheme (http/https)" "http" pg_scheme
  fi
  save_state "pg_port" "$pg_port"
  save_state "pg_path" "$pg_path"
  save_state "pg_scheme" "$pg_scheme"

  local pg_admin_user="" pg_admin_pass=""
  if confirm "Set PasarGuard admin credentials now (needed for the group dropdown feature, optional)?"; then
    ask "PasarGuard admin username" "" pg_admin_user
    ask_secret "PasarGuard admin password" "" pg_admin_pass
  fi

  local bot_format
  ask "Bot inbound-format for MySQL sync: 'plain' (Faoxima) or 'json_array' (legacy Mirza bot)" "plain" bot_format
  save_state "bot_format" "$bot_format"

  local mysql_user="" mysql_pass="" mysql_db=""
  local faoxima_cfg
  faoxima_cfg=$(find_faoxima_config)
  if [ -n "$faoxima_cfg" ]; then
    ok "Found a bot config.php at: $faoxima_cfg"
    if confirm "Auto-fill MySQL credentials from it?"; then
      local parsed_db
      parsed_db=$(parse_faoxima_config "$faoxima_cfg")
      mysql_user=$(echo "$parsed_db" | cut -d'|' -f1)
      mysql_pass=$(echo "$parsed_db" | cut -d'|' -f2)
      mysql_db=$(echo "$parsed_db" | cut -d'|' -f3)
      info "Detected MySQL user='${mysql_user}' db='${mysql_db}'"
    fi
  fi
  if [ -z "$mysql_user" ] && confirm "Configure MySQL bot-sync credentials manually?"; then
    ask "MySQL username" "" mysql_user
    ask_secret "MySQL password" "" mysql_pass
    ask "MySQL database name" "" mysql_db
  fi

  local env_lines=(
    "Environment=\"PANEL_TYPE=pasarguard\""
    "Environment=\"PASARGUARD_PORT=${pg_port}\""
    "Environment=\"PASARGUARD_SUB_PATH=/${pg_path}/\""
    "Environment=\"PASARGUARD_SCHEME=${pg_scheme}\""
    "Environment=\"BOT_INBOUND_FORMAT=${bot_format}\""
  )
  [ -n "$pg_admin_user" ] && env_lines+=("Environment=\"PASARGUARD_ADMIN_USER=${pg_admin_user}\"")
  [ -n "$pg_admin_pass" ] && env_lines+=("Environment=\"PASARGUARD_ADMIN_PASS=${pg_admin_pass}\"")
  [ -n "$mysql_user" ] && env_lines+=("Environment=\"MYSQL_USER=${mysql_user}\"")
  [ -n "$mysql_pass" ] && env_lines+=("Environment=\"MYSQL_PASS=${mysql_pass}\"")
  [ -n "$mysql_db" ] && env_lines+=("Environment=\"MYSQL_DB=${mysql_db}\"")

  write_env_override "${env_lines[@]}"
  ensure_pasarguard_backup_cleanup
}

install_flow_xui() {
  warn "x-ui mode auto-detects its own subscription path/port/domain at RUNTIME."
  local bot_format
  ask "Bot inbound-format for MySQL sync: 'plain' (Faoxima) or 'json_array' (legacy Mirza bot)" "json_array" bot_format
  save_state "bot_format" "$bot_format"

  local mysql_user="" mysql_pass="" mysql_db=""
  if confirm "Configure MySQL bot-sync credentials now?"; then
    ask "MySQL username" "" mysql_user
    ask_secret "MySQL password" "" mysql_pass
    ask "MySQL database name" "" mysql_db
  fi

  local env_lines=(
    "Environment=\"PANEL_TYPE=xui\""
    "Environment=\"BOT_INBOUND_FORMAT=${bot_format}\""
  )
  [ -n "$mysql_user" ] && env_lines+=("Environment=\"MYSQL_USER=${mysql_user}\"")
  [ -n "$mysql_pass" ] && env_lines+=("Environment=\"MYSQL_PASS=${mysql_pass}\"")
  [ -n "$mysql_db" ] && env_lines+=("Environment=\"MYSQL_DB=${mysql_db}\"")

  write_env_override "${env_lines[@]}"
}

# ---------------------------------------------------------------------------
# Top-level menu actions
# ---------------------------------------------------------------------------

action_full_install() {
  step "Full install"
  check_ram_and_offer_swap
  detect_web_server_conflicts || { pause; return; }

  local proxy_mode
  proxy_mode=$(detect_proxy_mode)

  echo "Binary install method:"
  echo "  1) Prebuilt binary from GitHub Releases (fast, recommended, no compiler needed)"
  echo "  2) Build from source on this server (slow on low-RAM VPS, needs Go + gcc)"
  local method="${SUB_AGG_BINARY_METHOD:-}"
  if [ -z "$method" ]; then
    ask "Choose 1 or 2" "1" method
  fi
  if [ "$method" = "2" ]; then
    install_binary_from_source || { pause; return; }
  else
    install_binary_prebuilt || { pause; return; }
  fi

  local panel_type
  panel_type=$(detect_panel_type)
  save_state "panel_type" "$panel_type"

  if [ "$panel_type" = "pasarguard" ]; then
    install_flow_pasarguard
  else
    install_flow_xui
  fi

  write_systemd_unit
  if [ "$proxy_mode" = "docker_nginx" ]; then
    ensure_real_ip_dropin
  fi
  systemctl enable "$SERVICE_NAME" >/dev/null 2>&1
  restart_service

  local domain=""
  if [ "$proxy_mode" = "docker_nginx" ]; then
    step "Handing off domain & SSL setup to agora-domain (Dual-layer mode)"
    ensure_domain_manager || { pause; return; }
    rm -f "$LAST_DOMAIN_FILE"
    if "$DOMAIN_MANAGER_BIN" --add-sub; then
      if [ -f "$LAST_DOMAIN_FILE" ]; then
        domain=$(cat "$LAST_DOMAIN_FILE")
        save_state "domain" "$domain"
      fi
    else
      warn "Domain setup was skipped or cancelled in agora-domain."
      warn "You can run 'agora-domain' anytime later to add your domain."
      pause
      return
    fi
  else
    domain=$(setup_domain_and_cert) || { pause; return; }
    write_apache_vhost "$domain" || { pause; return; }
  fi

  if [ "$panel_type" = "pasarguard" ] && [ -n "$domain" ]; then
    if confirm "Auto-configure PasarGuard's url_prefix to https://${domain} now?"; then
      configure_pasarguard_url_prefix
    else
      warn "Remember to set it manually later, or links issued by the panel will bypass Agora."
    fi
  fi

  ok "Install complete."
  if [ -n "$domain" ]; then
    echo ""
    echo "Next steps:"
    echo "  - Open https://${domain}/aggr-console"
    echo "  - Log in with admin/admin and change the password immediately."
  fi
  pause
}

action_change_domain() {
  local proxy_mode
  proxy_mode=$(detect_proxy_mode)

  if [ "$proxy_mode" = "docker_nginx" ]; then
    step "Dual-layer architecture detected -> launching agora-domain"
    info "To keep old domains active in parallel and avoid Docker Nginx conflicts,"
    info "all domain additions/removals on this server are handled by agora-domain."
    ensure_domain_manager || { pause; return; }
    rm -f "$LAST_DOMAIN_FILE"
    "$DOMAIN_MANAGER_BIN"
    if [ -f "$LAST_DOMAIN_FILE" ]; then
      local new_dom
      new_dom=$(cat "$LAST_DOMAIN_FILE")
      if [ -n "$new_dom" ]; then
        save_state "domain" "$new_dom"
        local panel_type
        panel_type=$(load_state "panel_type" "xui")
        if [ "$panel_type" = "pasarguard" ] && confirm "Update PasarGuard's url_prefix to https://${new_dom} too?"; then
          configure_pasarguard_url_prefix
        fi
      fi
    fi
    pause
    return
  fi

  local domain
  domain=$(setup_domain_and_cert) || { pause; return; }
  write_apache_vhost "$domain"
  local panel_type
  panel_type=$(load_state "panel_type" "xui")
  if [ "$panel_type" = "pasarguard" ] && confirm "Update PasarGuard's url_prefix to the new domain too?"; then
    configure_pasarguard_url_prefix
  fi
  pause
}

action_change_pasarguard_settings() {
  local panel_type
  panel_type=$(load_state "panel_type" "")
  if [ "$panel_type" != "pasarguard" ]; then
    warn "Current panel type is not PasarGuard (it's '${panel_type:-unset}')."
    if ! confirm "Switch this installation to PasarGuard mode?"; then
      return
    fi
    save_state "panel_type" "pasarguard"
  fi
  install_flow_pasarguard
  restart_service
  pause
}

action_change_mysql() {
  local mysql_user mysql_pass mysql_db bot_format
  ask "MySQL username" "" mysql_user
  ask_secret "MySQL password" "" mysql_pass
  ask "MySQL database name" "" mysql_db
  ask "Bot inbound-format ('plain' for Faoxima, 'json_array' for legacy Mirza bot)" "plain" bot_format
  write_env_override \
    "Environment=\"MYSQL_USER=${mysql_user}\"" \
    "Environment=\"MYSQL_PASS=${mysql_pass}\"" \
    "Environment=\"MYSQL_DB=${mysql_db}\"" \
    "Environment=\"BOT_INBOUND_FORMAT=${bot_format}\""
  restart_service
  pause
}

action_update_binary() {
  install_binary_prebuilt || { pause; return; }
  pause
}

action_status() {
  step "Service status"
  systemctl status "$SERVICE_NAME" --no-pager -l | head -20
  echo ""
  step "Recent logs"
  journalctl -u "$SERVICE_NAME" -n 30 --no-pager
  pause
}

action_reset_admin_password() {
  local username newpass
  ask "Console username to reset" "admin" username
  ask_secret "New password" "" newpass
  if [ -z "$newpass" ]; then
    err "Password cannot be empty."
    pause
    return
  fi
  "$BIN_PATH" reset-admin-password "$username" "$newpass"
  local domain
  domain=$(load_state "domain" "")
  if [ -n "$domain" ]; then
    ok "Password reset. Log in at https://${domain}/aggr-console"
  else
    ok "Password reset. Log in at your panel's /aggr-console URL."
  fi
  pause
}

action_uninstall() {
  warn "This will stop the service, remove the systemd unit, and remove the binary."
  if ! confirm "Proceed with uninstall?"; then
    return
  fi
  systemctl stop "$SERVICE_NAME" 2>/dev/null
  systemctl disable "$SERVICE_NAME" 2>/dev/null
  rm -f "$SERVICE_FILE"
  rm -rf "$OVERRIDE_DIR"
  systemctl daemon-reload
  rm -f "$BIN_PATH"
  rm -f "$LAUNCHER_PATH"
  ok "Service, binary, and launcher (agora) removed."
  if confirm "Also delete the database (main links, cached configs, admin password)?"; then
    rm -rf "$INSTALL_DIR"
    ok "Database and project directory deleted."
  fi
  pause
  exit 0
}

# ---------------------------------------------------------------------------
# Security submenu
# ---------------------------------------------------------------------------

security_install_fail2ban() {
  step "Installing fail2ban"
  apt-get update -y && apt-get install -y fail2ban
  cat > /etc/fail2ban/jail.d/sub-aggregator.conf << 'EOF'
[apache-auth]
enabled = true
port = http,https
logpath = /var/log/apache2/error.log
maxretry = 5
findtime = 600
bantime = 3600
EOF
  systemctl restart fail2ban
  ok "fail2ban installed and active."
  pause
}

security_basic_auth() {
  step "Adding an extra HTTP Basic Auth layer"
  local target_domain default_domain
  default_domain=$(load_state "pg_dashboard_domain" "")
  ask "Which DOMAIN's vhost should be protected? (e.g. PasarGuard's dashboard domain)" "$default_domain" target_domain
  if [ -z "$target_domain" ]; then
    err "No domain given, aborting."
    pause
    return
  fi
  save_state "pg_dashboard_domain" "$target_domain"

  local conf_file
  conf_file=$(grep -rl "ServerName[[:space:]]\+${target_domain}\b" /etc/apache2/sites-available/*.conf 2>/dev/null | head -1)
  if [ -z "$conf_file" ]; then
    err "Could not find an Apache vhost file with ServerName ${target_domain}."
    pause
    return
  fi
  ok "Found vhost file: $conf_file"

  local target_path htpasswd_user htpasswd_pass
  ask "Which path on ${target_domain} should be protected? (e.g. /dashboard/)" "/dashboard/" target_path
  ask "New Basic Auth username" "admin" htpasswd_user
  ask_secret "New Basic Auth password" "" htpasswd_pass

  mkdir -p /etc/apache2/secrets
  htpasswd -bc /etc/apache2/secrets/sub-aggregator.htpasswd "$htpasswd_user" "$htpasswd_pass" >/dev/null 2>&1 || {
    apt-get install -y apache2-utils
    htpasswd -bc /etc/apache2/secrets/sub-aggregator.htpasswd "$htpasswd_user" "$htpasswd_pass"
  }

  if grep -q "AuthType Basic" "$conf_file"; then
    warn "This vhost already has a Basic Auth block."
    pause
    return
  fi

  cp "$conf_file" "${conf_file}.bak-$(date +%s)"
  python3 - "$conf_file" "$target_path" << 'PYEOF'
import sys
conf_file, target_path = sys.argv[1], sys.argv[2]
with open(conf_file) as f:
    content = f.read()
block = f'''
    <Location "{target_path}">
        AuthType Basic
        AuthName "Restricted"
        AuthUserFile /etc/apache2/secrets/sub-aggregator.htpasswd
        Require valid-user
    </Location>
'''
content = content.replace("</VirtualHost>", block + "</VirtualHost>")
with open(conf_file, "w") as f:
    f.write(content)
PYEOF

  if apache2ctl configtest 2>&1 | grep -q "Syntax OK"; then
    systemctl reload apache2
    ok "Basic Auth added for ${target_path} on ${target_domain}."
  else
    err "Config test failed — reverting from backup."
    cp "${conf_file}.bak-"* "$conf_file" 2>/dev/null
    systemctl reload apache2
  fi
  pause
}

security_enable_pg_login_notifications() {
  step "Enabling PasarGuard login notifications"
  local pg_port pg_scheme pg_user pg_pass
  pg_port=$(load_state "pg_port" "8000")
  pg_scheme=$(load_state "pg_scheme" "http")
  ask "PasarGuard admin username" "$(load_state pg_admin_user)" pg_user
  ask_secret "PasarGuard admin password" "" pg_pass

  local token
  token=$(pasarguard_get_token "$pg_port" "$pg_scheme" "$pg_user" "$pg_pass")
  if [ -z "$token" ]; then
    err "Login failed."
    pause
    return
  fi

  local current_settings new_settings
  current_settings=$(curl -s "${pg_scheme}://127.0.0.1:${pg_port}/api/settings" -H "Authorization: Bearer $token")
  new_settings=$(CURRENT_SETTINGS="$current_settings" python3 << 'PYEOF' 2>/dev/null
import json, os
data = json.loads(os.environ["CURRENT_SETTINGS"])
ne = data.setdefault("notification_enable", {})
ne.setdefault("admin", {})["login"] = True
print(json.dumps(data))
PYEOF
)

  if [ -z "$new_settings" ]; then
    err "Could not parse settings automatically."
    pause
    return
  fi

  local put_result
  put_result=$(curl -s -o /dev/null -w "%{http_code}" -X PUT "${pg_scheme}://127.0.0.1:${pg_port}/api/settings" \
    -H "Authorization: Bearer $token" -H "Content-Type: application/json" -d "$new_settings")

  if [ "$put_result" = "200" ] || [ "$put_result" = "204" ]; then
    ok "Login notifications enabled."
  else
    err "API update returned HTTP $put_result."
  fi
  pause
}

security_rotate_pg_password_reminder() {
  step "Rotate PasarGuard admin password"
  echo "Please change it manually: PasarGuard Dashboard -> Admins -> Edit -> Password"
  pause
}

security_menu() {
  while true; do
    step "Security"
    echo " 1) Install fail2ban (brute-force protection)"
    echo " 2) Add extra HTTP Basic Auth in front of a path"
    echo " 3) Enable PasarGuard login notifications"
    echo " 4) Reminder: rotate PasarGuard admin password"
    echo " 0) Back"
    local choice
    ask "Choose an option" "0" choice
    case "$choice" in
      1) security_install_fail2ban ;;
      2) security_basic_auth ;;
      3) security_enable_pg_login_notifications ;;
      4) security_rotate_pg_password_reminder ;;
      0) return ;;
      *) warn "Invalid choice" ;;
    esac
  done
}

# ---------------------------------------------------------------------------
# Main menu
# ---------------------------------------------------------------------------

main_menu() {
  local mode_label
  mode_label=$(detect_proxy_mode)
  while true; do
    echo ""
    echo "=================================================================="
    echo "  Sub-Aggregator Panel Manager"
    echo "  Panel: $(load_state panel_type '(unset)') | Mode: ${mode_label} | Domain: $(load_state domain '(none)')"
    echo "=================================================================="
    echo " 1) Full install (first time)"
    echo " 2) Manage / Change domain (auto-routes to agora-domain on Docker Nginx)"
    echo " 3) Change PasarGuard settings (port/path/admin/MySQL)"
    echo " 4) Change MySQL / bot-sync credentials"
    echo " 5) Update binary from GitHub (safe atomic swap)"
    echo " 6) Service status and logs"
    echo " 7) Reset console admin password"
    echo " 8) Security"
    echo " 9) Uninstall"
    echo " 0) Exit"
    echo "=================================================================="
    local choice
    ask "Choose an option" "0" choice
    case "$choice" in
      1) action_full_install ;;
      2) action_change_domain ;;
      3) action_change_pasarguard_settings ;;
      4) action_change_mysql ;;
      5) action_update_binary ;;
      6) action_status ;;
      7) action_reset_admin_password ;;
      8) security_menu ;;
      9) action_uninstall ;;
      0) echo "Bye."; exit 0 ;;
      *) warn "Invalid choice" ;;
    esac
  done
}

# ---------------------------------------------------------------------------
# Global "agora" launcher command
# ---------------------------------------------------------------------------

LAUNCHER_PATH="/usr/local/bin/agora"
SCRIPT_REAL_PATH="$(readlink -f "${BASH_SOURCE[0]}")"

install_launcher_command() {
  if [ -f "$LAUNCHER_PATH" ] && [ "$(readlink -f "$LAUNCHER_PATH" 2>/dev/null)" = "$SCRIPT_REAL_PATH" ]; then
    return
  fi
  cat > "$LAUNCHER_PATH" << EOF
#!/usr/bin/env bash
exec sudo bash "${SCRIPT_REAL_PATH}" "\$@"
EOF
  chmod +x "$LAUNCHER_PATH"
  ok "Installed a global launcher: you can now just type 'agora' from anywhere to open this menu."
}

# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

require_root
mkdir -p "$INSTALL_DIR"
install_launcher_command
sync_state_from_existing_install

if [ "${SUB_AGG_INSTALL_MODE:-}" = "full" ]; then
  action_full_install
  exit $?
fi

main_menu