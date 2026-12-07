#!/bin/bash
set -euo pipefail

source_path=${1:?Supply the root-owned Jamf assignment JSON}
root='/Library/Application Support/Zasp'
target="$root/managed-enrollment.json"
[[ "$(/usr/bin/id -u)" == 0 && "$(/usr/bin/uname -s)" == Darwin ]]
[[ "$source_path" == /* && -f "$source_path" && ! -L "$source_path" ]]
[[ "$(/usr/bin/stat -f %u "$source_path")" == 0 ]]
mode=$(/usr/bin/stat -f %Lp "$source_path")
(( (8#$mode & 022) == 0 ))
/usr/bin/plutil -lint "$source_path" >/dev/null
if [[ ! -e "$root" ]]; then
  /usr/bin/install -d -m 0755 -o root -g wheel "$root"
fi
[[ -d "$root" && ! -L "$root" && "$(/usr/bin/stat -f %u "$root")" == 0 ]]
mode=$(/usr/bin/stat -f %Lp "$root")
(( (8#$mode & 022) == 0 ))
temp=$(/usr/bin/mktemp "$root/.managed-enrollment.XXXXXXXX")
trap '/bin/rm -f "$temp"' EXIT
/usr/bin/install -m 0600 -o root -g wheel "$source_path" "$temp"
/bin/mv -f "$temp" "$target"
if /bin/launchctl print system/ai.zasp.endpoint >/dev/null 2>&1; then
  /bin/launchctl kickstart -k system/ai.zasp.endpoint
elif [[ -f /Library/LaunchDaemons/ai.zasp.endpoint.plist ]]; then
  /bin/launchctl bootstrap system /Library/LaunchDaemons/ai.zasp.endpoint.plist
fi
