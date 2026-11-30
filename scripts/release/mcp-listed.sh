#!/usr/bin/env bash
# Usage: mcp-listed.sh (from the repository root)
# Whether the MCP Registry already lists mcp/package.json's version of mcp/server.json's server:
# writes listed=true or listed=false to $GITHUB_OUTPUT (stdout when unset).
set -euo pipefail
out=${GITHUB_OUTPUT:-/dev/stdout}
version=$(jq -r .version mcp/package.json)
name=$(jq -rn --arg n "$(jq -r .name mcp/server.json)" '$n|@uri')
url=${MCP_REGISTRY_URL:-https://registry.modelcontextprotocol.io}/v0/servers/$name/versions/$version
code=$(curl -sS -o /dev/null -w '%{http_code}' "$url")
case $code in
  200) echo "::notice::version $version is already on the MCP Registry"; echo "listed=true" >>"$out" ;;
  404) echo "version $version is not on the MCP Registry yet"; echo "listed=false" >>"$out" ;;
  *) echo "::error::the MCP Registry answered $code for $url"; exit 1 ;;
esac
