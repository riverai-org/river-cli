#!/bin/sh
# Install the River CLI (`river`) from GitHub Releases.
#
# Environment variables:
#   RIVER_VERSION       Release tag to install (e.g. v0.1.0 or 0.1.0).
#                       Defaults to resolving the latest release via redirect.
#   RIVER_INSTALL_DIR   Destination directory (defaults to "$HOME/.local/bin").
#   RIVER_DOWNLOAD_BASE Optional release base URL override for hermetic tests
#                       (defaults to https://github.com/riverai-org/river-cli/releases;
#                       enforces HTTPS except explicit loopback http://127.0.0.1
#                       or http://localhost).
set -eu

DEFAULT_DOWNLOAD_BASE="https://github.com/riverai-org/river-cli/releases"
MAX_FILESIZE_BYTES="104857600"

tmp_dir=""
stage_file=""
use_loopback_http=0
expected_sha=""
river_entry=""

fail() {
  printf 'river install: %s\n' "$*" >&2
  exit 1
}

cleanup() {
  if [ -n "$stage_file" ]; then
    rm -f "$stage_file"
  fi
  if [ -n "$tmp_dir" ]; then
    rm -rf "$tmp_dir"
  fi
}

need_cmd() {
  command -v "$1" > /dev/null 2>&1 || fail "Required command not found: $1"
}

detect_target() {
  dt_os=$(uname -s)
  dt_arch=$(uname -m)

  case "$dt_os" in
    Linux) dt_os_part="unknown-linux-gnu" ;;
    Darwin) dt_os_part="apple-darwin" ;;
    *) fail "Unsupported operating system: $dt_os (supported: Linux, macOS)" ;;
  esac

  case "$dt_arch" in
    x86_64|amd64) dt_arch_part="x86_64" ;;
    aarch64|arm64) dt_arch_part="aarch64" ;;
    *) fail "Unsupported architecture: $dt_arch (supported: x86_64, aarch64/arm64)" ;;
  esac

  printf '%s-%s\n' "$dt_arch_part" "$dt_os_part"
}

validate_download_base() {
  vdb_url=$1
  vdb_nl='
'
  case "$vdb_url" in
    ""|*"$vdb_nl"*|*" "*|*"	"*)
      fail "Invalid RIVER_DOWNLOAD_BASE: $vdb_url"
      ;;
  esac

  case "$vdb_url" in
    https://*)
      vdb_rest=${vdb_url#https://}
      vdb_host=${vdb_rest%%/*}
      case "$vdb_host" in
        ""|*@*) fail "Invalid RIVER_DOWNLOAD_BASE: $vdb_url" ;;
      esac
      use_loopback_http=0
      ;;
    http://127.0.0.1|http://127.0.0.1/*|http://127.0.0.1:*|\
    http://localhost|http://localhost/*|http://localhost:*)
      vdb_rest=${vdb_url#http://}
      vdb_hostport=${vdb_rest%%/*}
      case "$vdb_hostport" in
        127.0.0.1|localhost) ;;
        127.0.0.1:*|localhost:*)
          vdb_port=${vdb_hostport#*:}
          case "$vdb_port" in
            ""|*[!0123456789]*) fail "Invalid loopback port in RIVER_DOWNLOAD_BASE: $vdb_url" ;;
          esac
          ;;
        *) fail "Invalid loopback host in RIVER_DOWNLOAD_BASE: $vdb_url" ;;
      esac
      use_loopback_http=1
      ;;
    *)
      fail "RIVER_DOWNLOAD_BASE must use https:// (loopback http://127.0.0.1 or http://localhost is allowed for tests only): $vdb_url"
      ;;
  esac
}

is_allowed_loopback_redirect() {
  case "$1" in
    https://*)
      return 0
      ;;
    http://127.0.0.1|http://127.0.0.1/*|http://127.0.0.1:*|\
    http://localhost|http://localhost/*|http://localhost:*)
      ilr_rest=${1#http://}
      ilr_hostport=${ilr_rest%%/*}
      case "$ilr_hostport" in
        127.0.0.1|localhost) return 0 ;;
        127.0.0.1:*|localhost:*)
          ilr_port=${ilr_hostport#*:}
          case "$ilr_port" in
            ""|*[!0123456789]*) return 1 ;;
            *) return 0 ;;
          esac
          ;;
        *) return 1 ;;
      esac
      ;;
    *)
      return 1
      ;;
  esac
}

curl_fetch_loopback() {
  cfl_out=$1
  cfl_url=$2
  cfl_print_effective=$3
  cfl_hops=0

  while [ "$cfl_hops" -le 5 ]; do
    cfl_meta=$(curl --proto '=http,https' --max-redirs 0 \
      --silent --show-error \
      --connect-timeout 30 --max-time 300 --max-filesize "$MAX_FILESIZE_BYTES" \
      -o "$cfl_out" -w '%{http_code}\n%{redirect_url}' "$cfl_url") || return 1

    cfl_code=$(printf '%s\n' "$cfl_meta" | sed -n '1p')
    cfl_next=$(printf '%s\n' "$cfl_meta" | sed -n '2p')

    case "$cfl_code" in
      301|302|303|307|308)
        [ "$cfl_hops" -lt 5 ] || fail "Too many redirects fetching $cfl_url"
        [ -n "$cfl_next" ] || fail "Redirect from $cfl_url is missing Location header"
        is_allowed_loopback_redirect "$cfl_next" \
          || fail "Refusing insecure remote HTTP redirect target: $cfl_next"
        cfl_url=$cfl_next
        cfl_hops=$((cfl_hops + 1))
        ;;
      2??)
        if [ "$cfl_print_effective" -eq 1 ]; then
          printf '%s\n' "$cfl_url"
        fi
        return 0
        ;;
      *)
        printf 'curl: HTTP %s fetching %s\n' "$cfl_code" "$cfl_url" >&2
        return 1
        ;;
    esac
  done
  return 1
}

curl_fetch_to_file() {
  cftf_out=$1
  cftf_url=$2
  if [ "$use_loopback_http" -eq 1 ]; then
    curl_fetch_loopback "$cftf_out" "$cftf_url" 0
  else
    curl --proto '=https' --proto-redir '=https' --tlsv1.2 \
      --fail --silent --show-error --location --max-redirs 5 \
      --connect-timeout 30 --max-time 300 --max-filesize "$MAX_FILESIZE_BYTES" \
      -o "$cftf_out" "$cftf_url"
  fi
}

curl_resolve_effective_url() {
  creu_url=$1
  if [ "$use_loopback_http" -eq 1 ]; then
    curl_fetch_loopback /dev/null "$creu_url" 1
  else
    curl --proto '=https' --proto-redir '=https' --tlsv1.2 \
      --fail --silent --show-error --location --max-redirs 5 \
      --connect-timeout 30 --max-time 300 --max-filesize "$MAX_FILESIZE_BYTES" \
      -o /dev/null -w '%{url_effective}' "$creu_url"
  fi
}

validate_version() {
  vv_raw=$1
  vv_nl='
'
  case "$vv_raw" in
    ""|*"$vv_nl"*|*/*|*..*|*[!0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ.-]*)
      return 1
      ;;
  esac
  case "$vv_raw" in
    v*) vv_rest=${vv_raw#v} ;;
    *) return 1 ;;
  esac

  case "$vv_rest" in
    *.*)
      vv_major=${vv_rest%%.*}
      vv_r1=${vv_rest#*.}
      ;;
    *) return 1 ;;
  esac
  case "$vv_major" in
    ""|*[!0123456789]*) return 1 ;;
  esac

  case "$vv_r1" in
    *.*)
      vv_minor=${vv_r1%%.*}
      vv_r2=${vv_r1#*.}
      ;;
    *) return 1 ;;
  esac
  case "$vv_minor" in
    ""|*[!0123456789]*) return 1 ;;
  esac

  vv_patch=${vv_r2%%[-.]*}
  case "$vv_patch" in
    ""|*[!0123456789]*) return 1 ;;
  esac

  if [ "$vv_patch" != "$vv_r2" ]; then
    vv_sep_suffix=${vv_r2#"$vv_patch"}
    vv_suffix=${vv_sep_suffix#?}
    case "$vv_suffix" in
      ""|*[!0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ.]*)
        return 1
        ;;
    esac
  fi

  return 0
}

resolve_version() {
  rv_base=$1
  if [ -n "${RIVER_VERSION:-}" ]; then
    rv_tag=$RIVER_VERSION
    case "$rv_tag" in
      [0123456789]*) rv_tag="v${rv_tag}" ;;
    esac
    validate_version "$rv_tag" || fail "Invalid RIVER_VERSION: $RIVER_VERSION (expected vX.Y.Z)"
    printf '%s\n' "$rv_tag"
    return 0
  fi

  rv_effective=$(curl_resolve_effective_url "${rv_base}/latest") \
    || fail "Could not resolve latest release from ${rv_base}/latest"

  case "$rv_effective" in
    "${rv_base}/tag/"*)
      rv_tag=${rv_effective#"${rv_base}/tag/"}
      rv_tag=${rv_tag%%\?*}
      rv_tag=${rv_tag%%#*}
      ;;
    *)
      fail "Could not resolve latest release tag from ${rv_base}/latest (landed on ${rv_effective}). Set RIVER_VERSION explicitly."
      ;;
  esac

  validate_version "$rv_tag" || fail "Resolved invalid release tag: $rv_tag"
  printf '%s\n' "$rv_tag"
}

lookup_checksum() {
  lc_file=$1
  lc_target=$2
  lc_found=""
  lc_count=0
  lc_cr=$(printf '\r')

  while IFS= read -r lc_line || [ -n "$lc_line" ]; do
    lc_line=${lc_line%"$lc_cr"}
    [ -n "$lc_line" ] || continue
    case "$lc_line" in
      \#*) continue ;;
    esac

    lc_hash=${lc_line%%[[:space:]]*}
    lc_rest=${lc_line#"$lc_hash"}
    case "$lc_rest" in
      " "*|"	"*) ;;
      *) continue ;;
    esac

    while :; do
      case "$lc_rest" in
        " "*) lc_rest=${lc_rest#" "} ;;
        "	"*) lc_rest=${lc_rest#"	"} ;;
        *) break ;;
      esac
    done

    case "$lc_rest" in
      \**) lc_rest=${lc_rest#\*} ;;
    esac

    if [ "$lc_rest" = "$lc_target" ]; then
      lc_count=$((lc_count + 1))
      lc_found=$lc_hash
    fi
  done < "$lc_file"

  if [ "$lc_count" -eq 0 ]; then
    fail "No checksum entry found for ${lc_target} in SHA256SUMS"
  fi
  if [ "$lc_count" -ne 1 ]; then
    fail "Duplicate checksum entries found for ${lc_target} in SHA256SUMS"
  fi

  case "$lc_found" in
    *[!0123456789abcdefABCDEF]*)
      fail "Invalid SHA-256 checksum for ${lc_target} in SHA256SUMS"
      ;;
  esac
  if [ "${#lc_found}" -ne 64 ]; then
    fail "Invalid SHA-256 checksum length for ${lc_target} in SHA256SUMS"
  fi

  expected_sha=$(printf '%s' "$lc_found" | tr 'ABCDEF' 'abcdef')
}

compute_sha256() {
  cs_file=$1
  if command -v sha256sum > /dev/null 2>&1; then
    cs_out=$(sha256sum "$cs_file")
  elif command -v shasum > /dev/null 2>&1; then
    cs_out=$(shasum -a 256 "$cs_file")
  else
    fail "Neither sha256sum nor shasum is installed; cannot verify download integrity"
  fi

  cs_hex=${cs_out%%[[:space:]]*}
  cs_hex=$(printf '%s' "$cs_hex" | tr 'ABCDEF' 'abcdef')
  case "$cs_hex" in
    *[!0123456789abcdef]*) fail "Unexpected output from SHA-256 tool" ;;
  esac
  [ "${#cs_hex}" -eq 64 ] || fail "Unexpected SHA-256 digest length"
  printf '%s\n' "$cs_hex"
}

validate_and_extract() {
  vae_archive=$1
  vae_extract_dir=$2

  vae_list="$tmp_dir/tar-list.txt"
  vae_verbose="$tmp_dir/tar-verbose.txt"
  tar -tzf "$vae_archive" > "$vae_list" || fail "Failed to inspect archive ${vae_archive}"
  tar -tvzf "$vae_archive" > "$vae_verbose" || fail "Failed to inspect archive metadata ${vae_archive}"

  vae_count=0
  vae_river_count=0
  river_entry=""
  while IFS= read -r vae_path || [ -n "$vae_path" ]; do
    [ -n "$vae_path" ] || continue
    vae_count=$((vae_count + 1))
    case "$vae_path" in
      /*) fail "Refusing archive with absolute path: $vae_path" ;;
      ..|../*|*/..|*/../*) fail "Refusing archive with parent-directory traversal: $vae_path" ;;
    esac
    case "$vae_path" in
      river|./river)
        vae_river_count=$((vae_river_count + 1))
        river_entry=$vae_path
        ;;
    esac
  done < "$vae_list"

  [ "$vae_count" -gt 0 ] || fail "Archive is empty"
  [ "$vae_river_count" -eq 1 ] || fail "Archive must contain exactly one 'river' binary entry (found $vae_river_count)"

  while IFS= read -r vae_meta || [ -n "$vae_meta" ]; do
    [ -n "$vae_meta" ] || continue
    case "$vae_meta" in
      -*|d*) ;;
      *) fail "Refusing archive with non-regular entry: $vae_meta" ;;
    esac
  done < "$vae_verbose"

  mkdir -p "$vae_extract_dir"
  tar -xzf "$vae_archive" -C "$vae_extract_dir" "$river_entry" || fail "Failed to extract 'river' from archive"

  vae_bin="$vae_extract_dir/river"
  [ ! -L "$vae_bin" ] || fail "Extracted 'river' is a symlink, expected a regular file"
  [ -f "$vae_bin" ] || fail "Extracted 'river' is not a regular file"
  [ -s "$vae_bin" ] || fail "Extracted 'river' is empty"
}

main() {
  need_cmd curl
  need_cmd tar
  if ! command -v sha256sum > /dev/null 2>&1 && ! command -v shasum > /dev/null 2>&1; then
    fail "Required command not found: sha256sum or shasum"
  fi

  target=$(detect_target)

  download_base=${RIVER_DOWNLOAD_BASE:-$DEFAULT_DOWNLOAD_BASE}
  download_base=${download_base%/}
  validate_download_base "$download_base"

  if [ -n "${RIVER_INSTALL_DIR:-}" ]; then
    install_dir=$RIVER_INSTALL_DIR
  else
    [ -n "${HOME:-}" ] || fail "HOME is not set; set RIVER_INSTALL_DIR explicitly"
    install_dir="${HOME}/.local/bin"
  fi

  trap cleanup EXIT
  trap 'exit 129' HUP
  trap 'exit 130' INT
  trap 'exit 143' TERM

  tmp_dir=$(mktemp -d "${TMPDIR:-/tmp}/river-install.XXXXXX")
  chmod 0700 "$tmp_dir"

  version=$(resolve_version "$download_base")
  archive_name="river-${version}-${target}.tar.gz"
  archive_url="${download_base}/download/${version}/${archive_name}"
  checksums_url="${download_base}/download/${version}/SHA256SUMS"

  archive_path="${tmp_dir}/${archive_name}"
  checksums_path="${tmp_dir}/SHA256SUMS"

  curl_fetch_to_file "$checksums_path" "$checksums_url" || fail "Failed to download SHA256SUMS from ${checksums_url}"
  lookup_checksum "$checksums_path" "$archive_name"

  curl_fetch_to_file "$archive_path" "$archive_url" || fail "Failed to download ${archive_name} from ${archive_url}"
  actual_sha=$(compute_sha256 "$archive_path")

  if [ "$actual_sha" != "$expected_sha" ]; then
    fail "SHA-256 mismatch for ${archive_name} (expected ${expected_sha}, got ${actual_sha})"
  fi

  extract_dir="${tmp_dir}/extract"
  validate_and_extract "$archive_path" "$extract_dir"

  mkdir -p "$install_dir"
  stage_file=$(mktemp "${install_dir}/.river.XXXXXX")
  cp "${extract_dir}/river" "$stage_file"
  chmod 0755 "$stage_file"

  installed_version=$("$stage_file" --version) || fail "Downloaded binary failed to execute --version"

  mv -f "$stage_file" "${install_dir}/river"
  stage_file=""

  printf 'Installed %s to %s\n' "$installed_version" "${install_dir}/river"

  if [ "$install_dir" = "/" ]; then
    norm_install_dir="/"
  else
    norm_install_dir=${install_dir%/}
  fi

  case ":${PATH:-}:" in
    *":${norm_install_dir}:"*|*":${norm_install_dir}/:"*) ;;
    *)
      printf '\n%s is not in your PATH. Add it with:\n  export PATH="%s:%s"\n' \
        "$norm_install_dir" "$norm_install_dir" "\$PATH"
      ;;
  esac
}

main "$@"
