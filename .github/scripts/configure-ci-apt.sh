#!/usr/bin/env bash
# Runner-only setup: retain signed repositories while avoiding a stalled mirror.
set -euo pipefail
apt_root=${MRPATCHY_CI_APT_ROOT:-/etc/apt}
# Hosted runners list regional Azure and EC2 archive mirrors; both have stalled
# dependency setup, so route them to the primary archive. Signed-By is untouched.
for source in "$apt_root/sources.list" "$apt_root/sources.list.d/ubuntu.sources"; do
  if [ -f "$source" ]; then
    sudo sed -E -i \
      -e 's|https?://azure\.archive\.ubuntu\.com/ubuntu|https://archive.ubuntu.com/ubuntu|g' \
      -e 's|https?://[a-z0-9-]+\.ec2\.archive\.ubuntu\.com/ubuntu|https://archive.ubuntu.com/ubuntu|g' \
      "$source"
  fi
done
# The mirror list gets the same primary-first routing, but the regional mirrors are
# kept as last-priority fallbacks (#1899). Rewriting them away left only Canonical
# hosts, so an archive.ubuntu.com and security.ubuntu.com outage failed every
# required index. APT tries the next entry only after the earlier ones fail for a
# file, so the regional mirror is never preferred. Entries that omit a priority
# get one ahead of the fallback, since APT would otherwise rank them last. Each mirror serves the same
# InRelease, still verified against the unchanged archive keyring. Duplicate entries
# are dropped so a failing host is not tried twice per index. The runner's list is
# saved once and the result regenerated from it, so a rerun gives the same list.
mirrors="$apt_root/apt-mirrors.txt"
if [ -f "$mirrors" ]; then
  original="$mirrors.mrpatchy-original"
  [ -f "$original" ] || sudo cp -p "$mirrors" "$original"
  awk '
    function regional(uri) {
      return uri ~ /^https?:\/\/azure\.archive\.ubuntu\.com\/ubuntu(\/|$)/ ||
        uri ~ /^https?:\/\/[a-z0-9-]+\.ec2\.archive\.ubuntu\.com\/ubuntu(\/|$)/
    }
    function key(uri) { sub(/\/+$/, "", uri); return uri }
    {
      line = $0
      gsub(/https?:\/\/azure\.archive\.ubuntu\.com\/ubuntu/, "https://archive.ubuntu.com/ubuntu", line)
      gsub(/https?:\/\/[a-z0-9-]+\.ec2\.archive\.ubuntu\.com\/ubuntu/, "https://archive.ubuntu.com/ubuntu", line)
      if ($1 !~ /^[a-z]+:\/\//) { output[++lines] = line; next }
      for (i = 2; i <= NF; i++) if ($i ~ /^priority:[0-9]+$/ && substr($i, 10) + 0 > top) top = substr($i, 10) + 0
      if (regional($1) && !(key($1) in held)) { held[key($1)] = 1; fallback[++count] = $0 }
      fields = split(line, field, /[ \t]+/)
      if (key(field[1]) in seen) next
      seen[key(field[1])] = 1
      output[++lines] = line
      unranked[lines] = 1
      for (i = 2; i <= fields; i++) if (field[i] ~ /^priority:[0-9]+$/) delete unranked[lines]
    }
    END {
      # APT ranks an entry without a priority after every explicit one, so give
      # those entries explicit priorities ahead of the regional fallbacks.
      for (n = 1; n <= lines; n++) {
        if (n in unranked) output[n] = output[n] "\tpriority:" ++top
        print output[n]
      }
      for (n = 1; n <= count; n++) {
        fields = split(fallback[n], field, /[ \t]+/)
        out = field[1]
        for (i = 2; i <= fields; i++) if (field[i] !~ /^priority:/) out = out "\t" field[i]
        print out "\tpriority:" ++top
      }
    }
  ' "$original" | sudo tee "$mirrors" >/dev/null
fi
# The hosted Ubuntu image installs this feed, but these jobs use Ubuntu
# packages. A failure refreshing the unused feed blocks even those installs.
microsoft_source="$apt_root/sources.list.d/microsoft-prod.list"
if [ -f "$microsoft_source" ]; then
  sudo sed -E -i \
    '\@^[[:space:]]*deb(-src)?[[:space:]]+(\[[^]]*\][[:space:]]+)?https?://packages\.microsoft\.com/ubuntu/24\.04/prod/?([[:space:]]|$)@ s/^/# Disabled for Mr Patchy CI: /' \
    "$microsoft_source"
fi
sudo mkdir -p "$apt_root/apt.conf.d"
# Give APT time to try the existing mirrors within the native setup deadline.
# The transport timeout measures inactivity, so progressing transfers continue.
# Native package setup does not use translated package descriptions.
printf '%s\n' 'Acquire::Retries "2";' 'Acquire::http::Timeout "10";' 'Acquire::https::Timeout "10";' \
  'Acquire::Languages "none";' |
  sudo tee "$apt_root/apt.conf.d/99-mrpatchy-ci-network" >/dev/null
