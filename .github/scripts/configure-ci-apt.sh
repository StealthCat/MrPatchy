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
# Keep signed metadata sources and regional alternatives. In the normal order
# APT tries Canonical first, then the existing regional mirrors. Save the
# original list once so each run starts with the same source information.
mirrors="$apt_root/apt-mirrors.txt"
if [ -f "$mirrors" ]; then
  original="$mirrors.mrpatchy-original"
  [ -f "$original" ] || sudo cp -p "$mirrors" "$original"

  # The hosted apt transport still spent 30 seconds per failed request even
  # with a lower configured timeout. Probe only the pinned runner's required
  # release files, then prefer a reachable mirror already in the configured list.
  preferred=""
  if [ "${1:-}" = "--probe-mirrors" ] && command -v curl >/dev/null 2>&1; then
    probe_release() {
      curl --http1.1 --head --fail --silent --max-time 4 --output /dev/null -- "${1%/}/dists/$2/InRelease"
    }
    if ! probe_release https://archive.ubuntu.com/ubuntu noble ||
       ! probe_release https://archive.ubuntu.com/ubuntu noble-updates ||
       ! probe_release https://archive.ubuntu.com/ubuntu noble-backports ||
       ! probe_release https://security.ubuntu.com/ubuntu noble-security; then
      while IFS= read -r mirror; do
        if probe_release "$mirror" noble && probe_release "$mirror" noble-updates &&
           probe_release "$mirror" noble-backports && probe_release "$mirror" noble-security; then
          preferred="${mirror%/}"
          printf 'Ubuntu archive probe selected configured regional mirror %s\n' "$preferred"
          break
        fi
      done < <(awk '$1 ~ /^https?:\/\/(azure|[a-z0-9-]+\.ec2)\.archive\.ubuntu\.com\/ubuntu\/?$/ &&
                    !seen[$1]++ { print $1; if (++n == 2) exit }' "$original")
      if [ -z "$preferred" ]; then
        printf '%s\n' 'Ubuntu archive probe found no responsive regional mirror; retaining normal priorities.'
      fi
    else
      printf '%s\n' 'Ubuntu archive probe retained the primary mirror priorities.'
    fi
  fi
  awk -v preferred="$preferred" '
    function regional(uri) {
      return uri ~ /^https?:\/\/azure\.archive\.ubuntu\.com\/ubuntu(\/|$)/ ||
        uri ~ /^https?:\/\/[a-z0-9-]+\.ec2\.archive\.ubuntu\.com\/ubuntu(\/|$)/
    }
    function key(uri) { sub(/\/+$/, "", uri); return uri }
    function fallback_line(line, rank, parts, size, i, out) {
      size = split(line, parts, /[ \t]+/)
      out = parts[1]
      for (i = 2; i <= size; i++) if (parts[i] !~ /^priority:/) out = out "\t" parts[i]
      return out "\tpriority:" rank
    }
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
      if (preferred != "") {
        for (n = 1; n <= count; n++) {
          split(fallback[n], field, /[ \t]+/)
          if (key(field[1]) == preferred) {
            print fallback_line(fallback[n], 0)
            break
          }
        }
      }
      # APT ranks an entry without a priority after every explicit one, so give
      # those entries explicit priorities ahead of the regional fallbacks.
      for (n = 1; n <= lines; n++) {
        if (n in unranked) output[n] = output[n] "\tpriority:" ++top
        if (preferred != "") sub(/priority:0([ \t]|$)/, "priority:1 ", output[n])
        print output[n]
      }
      for (n = 1; n <= count; n++) {
        split(fallback[n], field, /[ \t]+/)
        if (key(field[1]) != preferred) print fallback_line(fallback[n], ++top)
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
# Native package setup installs named dependencies and does not use translated package descriptions.
printf '%s\n' 'Acquire::Retries "2";' 'Acquire::http::Timeout "30";' 'Acquire::https::Timeout "30";' \
  'Acquire::Languages "none";' |
  sudo tee "$apt_root/apt.conf.d/99-mrpatchy-ci-network" >/dev/null
