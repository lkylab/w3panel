#!/usr/bin/env bash
# =============================================================================
# W3Panel v2 Updater
# Usage: sudo bash update.sh [--branch=main]
# or: sudo w3panel-update
# =============================================================================
set -euo pipefail

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'
CYAN='\033[0;36m'; BOLD='\033[1m'; NC='\033[0m'

info()    { echo -e "${CYAN}[INFO]${NC}  $*"; }
success() { echo -e "${GREEN}[OK]${NC}    $*"; }
warn()    { echo -e "${YELLOW}[WARN]${NC}  $*"; }
error()   { echo -e "${RED}[ERROR]${NC} $*" >&2; }
die()     { error "$*"; exit 1; }

[[ $EUID -eq 0 ]] || die "Run as root: sudo bash update.sh"

INSTALL_DIR="/usr/local/w3panel"
VENV_DIR="$INSTALL_DIR/venv"
PANEL_USER="w3panel"
REPO_URL="https://github.com/lkylab/w3panel.git"
BRANCH="main"
FORCE_UPDATE="false"

for arg in "$@"; do
    case "$arg" in
        --branch=*) BRANCH="${arg#*=}" ;;
        --force)    FORCE_UPDATE="true" ;;
    esac
done

echo -e "${BOLD}"
echo "  ██╗    ██╗██████╗ ██████╗  █████╗ ███╗   ██╗███████╗██╗     "
echo "  ██║    ██║╚════██╗██╔══██╗██╔══██╗████╗  ██║██╔════╝██║     "
echo "  ██║ █╗ ██║ █████╔╝██████╔╝███████║██╔██╗ ██║█████╗  ██║     "
echo "  ██║███╗██║ ╚═══██╗██╔═══╝ ██╔══██║██║╚██╗██║██╔══╝  ██║     "
echo "  ╚███╔███╔╝██████╔╝██║     ██║  ██║██║ ╚████║███████╗███████╗"
echo "  ╚══╝╚══╝ ╚═════╝ ╚═╝     ╚═╝  ╚═╝╚═╝  ╚═══╝╚══════╝╚══════╝"
echo -e "${NC}"
echo -e "  ${CYAN}W3Panel v2 — System Updater${NC}"
echo -e "  Target branch: ${BRANCH}"
echo ""

info "Checking system..."
if [[ ! -d "$INSTALL_DIR" ]]; then
    die "W3Panel installation not found at $INSTALL_DIR. Please install first."
fi

TMP_SRC="/tmp/w3panel-update-$$"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" &>/dev/null && pwd)"
COMMIT_FILE="$INSTALL_DIR/.w3panel_commit"
INSTALLED_COMMIT=""
if [[ -f "$COMMIT_FILE" ]]; then
    INSTALLED_COMMIT="$(tr -d '[:space:]' < "$COMMIT_FILE")"
fi

exit_if_up_to_date() {
    local target_commit="$1"
    if [[ "$FORCE_UPDATE" != "true" ]] && [[ -n "$INSTALLED_COMMIT" ]] && [[ -n "$target_commit" ]] && [[ "$INSTALLED_COMMIT" == "$target_commit" ]]; then
        success "No updates available. W3Panel is already up to date (${target_commit:0:7})."
        exit 0
    fi
}

TARGET_COMMIT=""
if [[ -d "$SCRIPT_DIR/.git" ]]; then
    info "Checking remote updates in local repository ($SCRIPT_DIR)..."
    cd "$SCRIPT_DIR"
    if [[ -z "$INSTALLED_COMMIT" ]]; then
        INSTALLED_COMMIT="$(git rev-parse HEAD 2>/dev/null || true)"
    fi
    git fetch origin "$BRANCH"
    TARGET_COMMIT="$(git rev-parse "origin/$BRANCH")"
    exit_if_up_to_date "$TARGET_COMMIT"
    info "Applying updates (${INSTALLED_COMMIT:+${INSTALLED_COMMIT:0:7} -> }${TARGET_COMMIT:0:7})..."
    git reset --hard "origin/$BRANCH"
    SRC_DIR="$SCRIPT_DIR"
else
    info "Checking latest revision from ${REPO_URL} (${BRANCH})..."
    TARGET_COMMIT="$(git ls-remote "$REPO_URL" "refs/heads/$BRANCH" | awk '{print $1}' | head -n 1)"
    exit_if_up_to_date "$TARGET_COMMIT"
    info "Cloning latest code from ${REPO_URL} (${BRANCH})..."
    rm -rf "$TMP_SRC"
    git clone --depth 1 -b "$BRANCH" "$REPO_URL" "$TMP_SRC"
    SRC_DIR="$TMP_SRC"
    TARGET_COMMIT="$(git -C "$SRC_DIR" rev-parse HEAD 2>/dev/null || echo "$TARGET_COMMIT")"
fi

info "Updating panel files in ${INSTALL_DIR}..."
cp -r "$SRC_DIR"/{apps,packages,panel,services,static,templates,tests,manage.py,requirements.txt,install.sh,w3panel} "$INSTALL_DIR/"
[[ -f "$SRC_DIR/VERSION" ]] && cp "$SRC_DIR/VERSION" "$INSTALL_DIR/VERSION" || true
if [[ -n "$TARGET_COMMIT" ]]; then
    printf '%s\n' "$TARGET_COMMIT" > "$COMMIT_FILE"
fi
PANEL_VER="$(git -C "$SRC_DIR" describe --tags --exact-match HEAD 2>/dev/null || git -C "$SRC_DIR" describe --tags --abbrev=7 2>/dev/null || true)"
PANEL_VER="${PANEL_VER#v}"
if [[ -z "$PANEL_VER" ]]; then
    BASE_VER="2.0.0"
    [[ -f "$SRC_DIR/VERSION" ]] && BASE_VER="$(tr -d '[:space:]' < "$SRC_DIR/VERSION")"
    SHORT_SHA="${TARGET_COMMIT:0:7}"
    if [[ -z "$SHORT_SHA" ]]; then
        SHORT_SHA="$(git -C "$SRC_DIR" rev-parse --short=7 HEAD 2>/dev/null || true)"
    fi
    PANEL_VER="${BASE_VER}${SHORT_SHA:++${SHORT_SHA}}"
fi
printf '%s\n' "$PANEL_VER" > "$INSTALL_DIR/.w3panel_version"
if [[ -f "$SRC_DIR/update.sh" ]]; then
    cp "$SRC_DIR/update.sh" "$INSTALL_DIR/update.sh.tmp"
    chmod +x "$INSTALL_DIR/update.sh.tmp"
    mv -f "$INSTALL_DIR/update.sh.tmp" "$INSTALL_DIR/update.sh"
    ln -sf "$INSTALL_DIR/update.sh" /usr/local/bin/w3panel-update
fi

# Install CLI
if [[ -f "$SRC_DIR/w3panel" ]]; then
    cp "$SRC_DIR/w3panel" "$INSTALL_DIR/w3panel.tmp"
    chmod +x "$INSTALL_DIR/w3panel.tmp"
    mv -f "$INSTALL_DIR/w3panel.tmp" "$INSTALL_DIR/w3panel"
    ln -sf "$INSTALL_DIR/w3panel" /usr/local/bin/w3panel
fi

# Install test runner helper
cat << 'EOF' > /usr/local/bin/w3panel-test
#!/usr/bin/env bash
cd /usr/local/w3panel || exit 1
export DJANGO_SETTINGS_MODULE=panel.settings
if [[ $# -eq 0 ]]; then
    /usr/local/w3panel/venv/bin/python manage.py test tests
else
    /usr/local/w3panel/venv/bin/python manage.py test "$@"
fi
EOF
chmod +x /usr/local/bin/w3panel-test

chown -R "$PANEL_USER":"$PANEL_USER" "$INSTALL_DIR"
mkdir -p "$INSTALL_DIR/db" "$INSTALL_DIR/logs"
chmod 700 "$INSTALL_DIR/db" "$INSTALL_DIR/logs"
chmod 600 "$INSTALL_DIR/db/panel.db" "$INSTALL_DIR/db/secret_key" 2>/dev/null || true
success "Panel source files updated"

info "Updating Python dependencies..."
sudo -u "$PANEL_USER" "$VENV_DIR/bin/pip" install -q -r "$INSTALL_DIR/requirements.txt"
success "Python dependencies up to date"

info "Applying database migrations and collecting static assets..."
cd "$INSTALL_DIR"
export DJANGO_SETTINGS_MODULE=panel.settings
sudo -u "$PANEL_USER" "$VENV_DIR/bin/python" manage.py migrate --run-syncdb
sudo -u "$PANEL_USER" "$VENV_DIR/bin/python" manage.py collectstatic --noinput
success "Migrations and static files completed"

info "Restarting W3Panel services..."
for unit_file in /etc/systemd/system/w3panel-admin.service /etc/systemd/system/w3panel-user.service; do
    if [[ -f "$unit_file" ]]; then
        grep -q -- '--timeout 300' "$unit_file" && sed -i 's/--timeout 300/--timeout 1800/g' "$unit_file"
        grep -q -- '--threads' "$unit_file" || sed -i 's/--workers 2 /--workers 2 --threads 8 /g' "$unit_file"
    fi
done
systemctl daemon-reload
systemctl restart w3panel-admin w3panel-user
success "Services restarted"

if [[ -d "$TMP_SRC" ]]; then
    rm -rf "$TMP_SRC"
fi

echo ""
echo -e "${GREEN}${BOLD}✓ W3Panel has been successfully updated to latest version!${NC}"
echo ""
