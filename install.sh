#!/bin/bash
# Installs or updates the Jenkins MCP server. Run from the repository folder:
#   sudo ./install.sh
set -euo pipefail
cd "$(dirname "$0")"
[ "$(id -u)" = 0 ] || { echo "Run this with sudo."; exit 1; }

PYTHON="${PYTHON:-python3.11}"
APP=/opt/jenkins-mcp
CONF=/etc/jenkins-mcp/env

command -v "$PYTHON" >/dev/null || dnf install -y python3.11

# A separate Linux user. It belongs to no other group and needs no sudo rights.
id jenkins-mcp >/dev/null 2>&1 || useradd --create-home --shell /bin/bash jenkins-mcp

# Root owns the code, so the MCP login cannot change it.
install -d -m 755 "$APP"
"$PYTHON" -m venv "$APP/venv"
"$APP/venv/bin/pip" install --quiet --require-hashes --only-binary :all: -r requirements.txt
install -m 644 server.py "$APP/server.py"

# Settings are asked for once and kept on later updates.
if [ ! -f "$CONF" ]; then
  read -rp "Jenkins URL [http://localhost:8080]: " url
  read -rp "Jenkins user [claude-mcp]: " user
  read -rsp "API token for that user (hidden): " token; echo
  [ -n "$token" ] || { echo "A token is required."; exit 1; }
  install -d -m 750 -g jenkins-mcp /etc/jenkins-mcp
  install -m 640 -g jenkins-mcp /dev/null "$CONF"
  {
    printf 'JENKINS_URL=%q\n' "${url:-http://localhost:8080}"
    printf 'JENKINS_USER=%q\n' "${user:-claude-mcp}"
    printf 'JENKINS_TOKEN=%q\n' "$token"
    echo 'ALLOW_BUILDS=false'
    echo 'BUILD_ALLOWLIST=""'
  } > "$CONF"
fi

# The only command that the SSH keys can run. $1 is the person's name.
cat > /usr/local/bin/jenkins-mcp <<'EOF'
#!/bin/bash
set -a
. /etc/jenkins-mcp/env || exit 1
MCP_CALLER="${1:-unknown}"
set +a
exec /opt/jenkins-mcp/venv/bin/python -I /opt/jenkins-mcp/server.py \
  2> >(exec logger -t "jenkins-mcp-$MCP_CALLER")
EOF
chmod 755 /usr/local/bin/jenkins-mcp

# Keep the audit log after a reboot.
if [ ! -d /var/log/journal ]; then
  mkdir -p /var/log/journal
  systemctl restart systemd-journald
fi
echo "Installed. Add people with: sudo ./add-person.sh <name> '<public key>'"
