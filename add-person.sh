#!/bin/bash
# Gives one person access: sudo ./add-person.sh <name> '<public key>'
# The key can only start the MCP server. It cannot open a shell.
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "Run this with sudo."; exit 1; }
name="${1:-}"; key="${2:-}"
[[ "$name" =~ ^[a-z][a-z0-9-]{0,30}$ ]] || { echo "Name: lowercase letters, digits and hyphens."; exit 1; }
[[ "$key" =~ ^ssh-ed25519\ [A-Za-z0-9+/=]+(\ [^\"]*)?$ && "$key" != *$'\n'* ]] ||
  { echo "Paste the one-line ssh-ed25519 PUBLIC key (the .pub file)."; exit 1; }

dir=/home/jenkins-mcp/.ssh
file="$dir/authorized_keys"
install -d -m 700 -o jenkins-mcp -g jenkins-mcp "$dir"
touch "$file"
if grep -qF "/usr/local/bin/jenkins-mcp $name\"" "$file"; then
  echo "$name already has a key. Delete that line in $file first."; exit 1
fi
echo "restrict,command=\"/usr/local/bin/jenkins-mcp $name\" $key" >> "$file"
chown jenkins-mcp:jenkins-mcp "$file"
chmod 600 "$file"
echo "Added $name."
