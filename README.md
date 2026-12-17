# Jenkins MCP server

Lets Claude read Jenkins jobs, builds, logs, the queue and agents. Read-only by default.

| File | Purpose |
| --- | --- |
| `server.py` | The MCP server |
| `install.sh` | Installs or updates it on the Jenkins server (Amazon Linux 2023) |
| `add-person.sh` | Gives one person an SSH key entry that can only start the server |
| `requirements.in`, `requirements.txt` | Dependencies, pinned with checksums |

```bash
sudo ./install.sh
sudo ./add-person.sh <name> '<public key>'
```

Settings live in `/etc/jenkins-mcp/env` on the server. Never commit a Jenkins token to this repository.

To update dependencies, edit `requirements.in`, then run:

```bash
uv pip compile --universal --python-version 3.11 --generate-hashes --no-header requirements.in -o requirements.txt
```
