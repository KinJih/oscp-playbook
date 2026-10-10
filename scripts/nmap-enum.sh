#!/usr/bin/env bash
set -Eeuo pipefail

usage() {
  cat <<'EOF'
Usage:
  ./scripts/nmap-enum.sh [options] <target-ip> [output-dir]

Examples:
  ./scripts/nmap-enum.sh 192.168.115.189 192/189
  ./scripts/nmap-enum.sh --min-rate 5000 --udp-top-ports 200 192.168.115.189 192/189
  ./scripts/nmap-enum.sh --udp-include-filtered --host-discovery "-Pn" 192.168.115.189 192/189

Options:
  --min-rate N             TCP all-ports scan rate. Default: 3000
  --udp-top-ports N        Number of UDP top ports to scan. Default: 100
  --udp-include-filtered   Include open|filtered UDP ports in the UDP service scan.
  --host-discovery FLAGS   Optional host discovery flags split on whitespace, e.g. "-Pn". Default: empty
  --host-discovery-arg ARG Repeatable exact nmap host discovery argument.

Environment fallback:
  MIN_RATE              TCP all-ports scan rate. Default: 3000
  UDP_TOP_PORTS         Number of UDP top ports to scan. Default: 100
  UDP_INCLUDE_FILTERED  If 1, include open|filtered UDP ports in the UDP service scan. Default: 0
  NMAP_HOST_DISCOVERY   Optional host discovery flags, e.g. "-Pn". Default: empty
EOF
}

min_rate="${MIN_RATE:-3000}"
udp_top_ports="${UDP_TOP_PORTS:-100}"
udp_include_filtered="${UDP_INCLUDE_FILTERED:-0}"
nmap_host_discovery="${NMAP_HOST_DISCOVERY:-}"
nmap_host_discovery_args=()

positionals=()
while [[ "$#" -gt 0 ]]; do
  case "$1" in
    -h|--help)
      usage
      exit 0
      ;;
    --min-rate)
      min_rate="${2:?--min-rate requires a value}"
      shift 2
      ;;
    --udp-top-ports)
      udp_top_ports="${2:?--udp-top-ports requires a value}"
      shift 2
      ;;
    --udp-include-filtered)
      udp_include_filtered=1
      shift
      ;;
    --host-discovery)
      nmap_host_discovery="${2:?--host-discovery requires a value}"
      shift 2
      ;;
    --host-discovery-arg)
      nmap_host_discovery_args+=("${2:?--host-discovery-arg requires a value}")
      shift 2
      ;;
    --)
      shift
      positionals+=("$@")
      break
      ;;
    --*)
      printf 'Unknown option: %s\n\n' "$1" >&2
      usage >&2
      exit 2
      ;;
    *)
      positionals+=("$1")
      shift
      ;;
  esac
done

if [[ "${#positionals[@]}" -lt 1 ]]; then
  usage
  exit 0
fi

target_ip="${positionals[0]}"
out_dir="${positionals[1]:-$target_ip}"

mkdir -p "$out_dir"

tcp_all="$out_dir/nmap-tcp-allports.txt"
udp_top="$out_dir/nmap-udp-top${udp_top_ports}.txt"
tcp_services="$out_dir/nmap-tcp-services.txt"
udp_services="$out_dir/nmap-udp-services.txt"
report="$out_dir/nmap-enum-report.md"

sudo_cmd=(sudo)
if [[ "${EUID:-$(id -u)}" -eq 0 ]]; then
  sudo_cmd=()
fi

split_flags() {
  local raw="${1:-}"
  if [[ -n "$raw" ]]; then
    # Backward compatibility for simple flag strings. Use --host-discovery-arg for exact values containing whitespace.
    # shellcheck disable=SC2206
    printf '%s\n' ${raw}
  fi
}

quote_cmd() {
  local quoted=()
  local arg
  for arg in "$@"; do
    if [[ "$arg" =~ ^[A-Za-z0-9_./:=,@%+-]+$ ]]; then
      quoted+=("$arg")
    else
      quoted+=("$(printf '%q' "$arg")")
    fi
  done
  printf '%s\n' "${quoted[*]}"
}

run_and_log() {
  local bin="$1"
  local cmd_text
  cmd_text="$(quote_cmd "$@")"
  commands+=("$cmd_text")
  printf '%s\n' "$cmd_text"

  if ! command -v "$bin" >/dev/null 2>&1; then
    printf '[!] %s not found in PATH.\n' "$bin"
    return 127
  fi

  if ! "$@"; then
    printf '[!] Command exited non-zero: %s\n' "$cmd_text"
    return 1
  fi
}

ensure_output_file() {
  local file="$1"
  local label="$2"
  if [[ ! -s "$file" ]]; then
    printf 'Skipped or failed: %s did not produce output.\n' "$label" > "$file"
  fi
}

extract_tcp_ports() {
  awk -F/ '/^[0-9]+\/tcp[[:space:]]+open/ { ports = ports sep $1; sep = "," } END { print ports }' "$1"
}

extract_udp_ports() {
  if [[ "$udp_include_filtered" == "1" ]]; then
    awk -F/ '/^[0-9]+\/udp[[:space:]]+open/ { ports = ports sep $1; sep = "," } END { print ports }' "$1"
  else
    awk -F/ '/^[0-9]+\/udp[[:space:]]+open[[:space:]]/ && $0 !~ /open\|filtered/ { ports = ports sep $1; sep = "," } END { print ports }' "$1"
  fi
}

extract_service_table() {
  local file="$1"
  if [[ ! -s "$file" ]]; then
    return 0
  fi

  awk '
    /^PORT[[:space:]]+STATE[[:space:]]+/ { in_table = 1; print; next }
    in_table && /^[[:space:]]*$/ { exit }
    in_table && /^[0-9]+\/(tcp|udp)[[:space:]]+/ { print }
  ' "$file" | sed '/^[[:space:]]*$/d'
}

emit_service_markdown_rows() {
  local file="$1"

  if [[ ! -s "$file" ]]; then
    return 0
  fi

  awk '
    function escape_md(value) {
      gsub(/\|/, "\\|", value)
      return value
    }

    /^[0-9]+\/(tcp|udp)[[:space:]]+/ {
      split($1, port_proto, "/")
      port = port_proto[1]
      proto = toupper(port_proto[2])

      service = $3
      notes = ""
      for (i = 4; i <= NF; i++) {
        notes = notes (notes == "" ? "" : " ") $i
      }
      if (notes == "") {
        notes = "-"
      }

      printf "| %s | %s | %s | %s |\n", port, proto, escape_md(service), escape_md(notes)
    }
  ' "$file"
}

commands=()

mapfile -t host_flags < <(split_flags "$nmap_host_discovery")
host_flags+=("${nmap_host_discovery_args[@]}")

echo "[*] TCP all-ports scan..."
if ! run_and_log nmap "${host_flags[@]}" -p- --min-rate "$min_rate" -oN "$tcp_all" "$target_ip"; then
  ensure_output_file "$tcp_all" "TCP all-ports scan"
fi

echo "[*] UDP top ${udp_top_ports} scan..."
if ! run_and_log "${sudo_cmd[@]}" nmap "${host_flags[@]}" -sU --top-ports "$udp_top_ports" -oN "$udp_top" "$target_ip"; then
  ensure_output_file "$udp_top" "UDP top-ports scan"
fi

tcp_ports="$(extract_tcp_ports "$tcp_all")"
udp_ports="$(extract_udp_ports "$udp_top")"

if [[ -n "$tcp_ports" ]]; then
  echo "[*] TCP service scan: $tcp_ports"
  if ! run_and_log nmap "${host_flags[@]}" -sC -sV -O -p "$tcp_ports" -oN "$tcp_services" "$target_ip"; then
    ensure_output_file "$tcp_services" "TCP service scan"
  fi
else
  echo "[!] No open TCP ports found; skipping TCP service scan."
  : > "$tcp_services"
fi

if [[ -n "$udp_ports" ]]; then
  echo "[*] UDP service scan: $udp_ports"
  if ! run_and_log "${sudo_cmd[@]}" nmap "${host_flags[@]}" -sU -sC -sV -p "$udp_ports" -oN "$udp_services" "$target_ip"; then
    ensure_output_file "$udp_services" "UDP service scan"
  fi
else
  echo "[!] No open UDP ports found; skipping UDP service scan."
  : > "$udp_services"
fi

{
  printf '**Port Scan Results**\n\n'
  printf 'Initial TCP and UDP scans identified the following open ports on **%s**.\n\n' "$target_ip"

  printf '```bash\n'
  printf '%s\n' "${commands[@]}"
  printf '```\n\n'

  printf '```text\n'
  if [[ -n "$tcp_ports" ]]; then
    extract_service_table "$tcp_services"
  else
    printf 'No open TCP ports found.\n'
  fi

  if [[ -n "$udp_ports" ]]; then
    printf '\n'
    extract_service_table "$udp_services"
  fi
  printf '```\n\n'

  printf '| Port | Protocol | Service | Version/Notes |\n'
  printf '| ---- | -------- | ------- | ------------- |\n'
  if [[ -n "$tcp_ports" ]]; then
    emit_service_markdown_rows "$tcp_services"
  fi
  if [[ -n "$udp_ports" ]]; then
    emit_service_markdown_rows "$udp_services"
  fi
  if [[ -z "$tcp_ports" && -z "$udp_ports" ]]; then
    printf '| [TODO] | TCP/UDP | [TODO] | [TODO] |\n'
  fi
  printf '\n\n'

  printf '**TODO Further Enumeration Results**\n'
} > "$report"

echo "[+] TCP ports: ${tcp_ports:-none}"
echo "[+] UDP ports: ${udp_ports:-none}"
echo "[+] Report snippet written to: $report"
