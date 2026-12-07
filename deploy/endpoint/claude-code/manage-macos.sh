#!/bin/bash
set -euo pipefail

# Invoke as root on assigned staging Macs after provisioning the managed endpoint config.
[[ "$(/usr/bin/uname -s)" == Darwin && "$(/usr/bin/id -u)" == 0 ]] || exit 1
source_file='/Library/Application Support/Zasp/claude-code/managed-mcp.fragment.json'
settings='/Library/Application Support/ClaudeCode'
installed="$settings/managed-settings.d/90-zasp-endpoint-mcp.json"

secure_directory() {
  [[ -d "$1" && ! -L "$1" && "$(/usr/bin/stat -f %Su "$1")" == root ]]
  local permissions
  permissions=$(/usr/bin/stat -f '%OLp' "$1")
  (( (8#$permissions & 8#022) == 0 ))
}

case "${1:-}" in
  install)
    [[ -f "$source_file" && ! -L "$source_file" ]]
    secure_directory '/Library/Application Support'
    secure_directory '/Library/Application Support/Zasp'
    secure_directory "${source_file%/*}"
    if [[ ! -e "$settings" && ! -L "$settings" ]]; then
      /usr/bin/install -d -o root -g wheel -m 0755 "$settings"
    fi
    secure_directory "$settings"
    if [[ ! -e "${installed%/*}" && ! -L "${installed%/*}" ]]; then
      /usr/bin/install -d -o root -g wheel -m 0755 "${installed%/*}"
    fi
    secure_directory "${installed%/*}"
    if [[ -e "$installed" || -L "$installed" ]]; then
      [[ -f "$installed" && ! -L "$installed" ]]
      /usr/bin/cmp -s "$source_file" "$installed"
      exit
    fi
    tmp=$(/usr/bin/mktemp "${installed%/*}/.zasp-mcp.XXXXXX")
    trap '/bin/rm -f "$tmp"' EXIT
    /usr/bin/install -o root -g wheel -m 0644 "$source_file" "$tmp"
    if ! /bin/ln "$tmp" "$installed"; then
      [[ -f "$installed" && ! -L "$installed" ]]
      /usr/bin/cmp -s "$source_file" "$installed"
    fi
    ;;
  remove)
    if [[ ! -e "$installed" && ! -L "$installed" ]]; then
      exit 0
    fi
    secure_directory "$settings"
    secure_directory "${installed%/*}"
    [[ -f "$installed" && ! -L "$installed" ]]
    /usr/bin/cmp -s "$source_file" "$installed"
    /bin/rm "$installed"
    ;;
  *)
    printf 'Usage: %s install|remove\n' "$0" >&2
    exit 1
    ;;
esac
