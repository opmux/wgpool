#!/bin/sh
# Simultaneous live tester for SOCKS5 proxies (POSIX sh, OpenWrt & Linux compatible)

set -u

DEFAULT_IP="192.168.2.1"
DEFAULT_IP_URL="https://api.ipify.org"
DEFAULT_SIZE_MB="25" # 25 MB

PORTS_ARG=""
PROXY_IP="$DEFAULT_IP"
MODE="both" # connect | download | both
INTERVAL="2"
CONN_TIMEOUT="15"
DL_TIMEOUT="6000"
DEFAULT_COUNT="10"
COUNT="$DEFAULT_COUNT" # 0 = loop until Ctrl-C
SIZE_MB="$DEFAULT_SIZE_MB"
DL_BYTES=""
DL_URL=""
IP_URL="$DEFAULT_IP_URL"

usage() {
	cat <<EOF
Usage:
  $0 <port|p1,p2,...> [ip] [options]

Examples:
  $0 2080
  $0 2080,2081,2082,2083
  $0 2080,2081 192.168.2.1 --mode connect --interval 3
  $0 2080,2083 --mode download --size 500 --timeout 120
  $0 2080,2081,2082,2083 --mode both --count 1

Options:
  --mode <connect|download|both>  Test mode (default: both)
  --size <N>                      Download size in MB (default: $DEFAULT_SIZE_MB)
  --url <URL>                     Custom download URL (overrides --size)
  --ip-url <URL>                  Connect/exit-IP check URL (default: $DEFAULT_IP_URL)
  --interval <sec>                Pause between rounds (default: 2)
  --conn-timeout <sec>            Max time per connect check (default: 15)
  --timeout <sec>                 Max time per download (default: 60)
  --count <N>                     Rounds per port, 0 = infinite (default: $DEFAULT_COUNT)
  -h, --help                      Show this help
EOF
}

# Parse positional args and flags
pos=0
while [ $# -gt 0 ]; do
	case "$1" in
		-h|--help)
			usage
			exit 0
			;;
		--mode)
			[ $# -ge 2 ] || { echo "error: --mode requires a value" >&2; exit 2; }
			MODE="$2"; shift 2
			;;
		--size)
			[ $# -ge 2 ] || { echo "error: --size requires a value" >&2; exit 2; }
			SIZE_MB="$2"; shift 2
			;;
		--url)
			[ $# -ge 2 ] || { echo "error: --url requires a value" >&2; exit 2; }
			DL_URL="$2"; shift 2
			;;
		--ip-url)
			[ $# -ge 2 ] || { echo "error: --ip-url requires a value" >&2; exit 2; }
			IP_URL="$2"; shift 2
			;;
		--interval)
			[ $# -ge 2 ] || { echo "error: --interval requires a value" >&2; exit 2; }
			INTERVAL="$2"; shift 2
			;;
		--conn-timeout)
			[ $# -ge 2 ] || { echo "error: --conn-timeout requires a value" >&2; exit 2; }
			CONN_TIMEOUT="$2"; shift 2
			;;
		--timeout)
			[ $# -ge 2 ] || { echo "error: --timeout requires a value" >&2; exit 2; }
			DL_TIMEOUT="$2"; shift 2
			;;
		--count)
			[ $# -ge 2 ] || { echo "error: --count requires a value" >&2; exit 2; }
			COUNT="$2"; shift 2
			;;
		-*)
			echo "error: unknown option: $1" >&2
			usage >&2
			exit 2
			;;
		*)
			pos=$((pos + 1))
			if [ "$pos" -eq 1 ]; then
				PORTS_ARG="$1"
			elif [ "$pos" -eq 2 ]; then
				PROXY_IP="$1"
			else
				echo "error: unexpected argument: $1" >&2
				usage >&2
				exit 2
			fi
			shift
			;;
	esac
done

[ -n "$PORTS_ARG" ] || { usage >&2; exit 2; }
case "$SIZE_MB" in
	''|*[!0-9]*) echo "error: --size must be a non-negative integer" >&2; exit 2 ;;
esac
case "$MODE" in
	connect|download|both) ;;
	*) echo "error: --mode must be connect, download, or both" >&2; exit 2 ;;
esac
command -v curl >/dev/null 2>&1 || { echo "error: curl is required" >&2; exit 1; }

# Convert MB to bytes
DL_BYTES=$((SIZE_MB * 1024 * 1024))
[ -n "$DL_URL" ] || DL_URL="https://speed.cloudflare.com/__down?bytes=${DL_BYTES}"

# Validate and normalize port list
PORTS=""
for p in $(printf "%s" "$PORTS_ARG" | tr ',' ' '); do
	case "$p" in
		''|*[!0-9]*) echo "error: invalid port '$p'" >&2; exit 2 ;;
	esac
	if [ "$p" -lt 1 ] || [ "$p" -gt 65535 ]; then
		echo "error: port out of range '$p'" >&2
		exit 2
	fi
	PORTS="$PORTS $p"
done
PORTS="$(printf "%s" "$PORTS" | sed 's/^ *//')"

TMPDIR="$(mktemp -d 2>/dev/null || mktemp -d -t wgpooltest)"
CLEANED=0

fmt_bytes() {
	awk -v b="${1:-0}" 'BEGIN {
		if (b >= 1048576) printf "%.1fM", b/1048576;
		else if (b >= 1024) printf "%.0fK", b/1024;
		else printf "%dB", b;
	}'
}

fmt_speed() {
	awk -v b="${1:-0}" 'BEGIN {
		if (b >= 1048576) printf "%.2fMB/s", b/1048576;
		else if (b >= 1024) printf "%.0fKB/s", b/1024;
		else printf "%dB/s", b;
	}'
}

fmt_ms() {
	awk -v s="${1:-0}" 'BEGIN { printf "%dms", s*1000 }'
}

# Atomically write one port's status line
# Fields separated by '|':
# phase|exit_ip|flips|ok|fail|http|conn_ms|ttfb_ms|dl_info|speed|last_err
write_state() {
	port="$1"
	shift
	tmp="$TMPDIR/$port.state.tmp"
	printf "%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s\n" \
		"$1" "$2" "$3" "$4" "$5" "$6" "$7" "$8" "$9" "${10}" "${11}" >"$tmp"
	mv -f "$tmp" "$TMPDIR/$port.state"
}

run_connect() {
	port="$1"
	proxy="${PROXY_IP}:${port}"
	ipf="$TMPDIR/$port.ip"
	metaf="$TMPDIR/$port.cmeta"
	errf="$TMPDIR/$port.cerr"
	: >"$ipf"; : >"$metaf"; : >"$errf"

	curl -sS --socks5-hostname "$proxy" \
		--connect-timeout 10 -m "$CONN_TIMEOUT" \
		-o "$ipf" \
		-w "%{http_code}|%{time_connect}|%{time_starttransfer}|%{time_total}\n" \
		"$IP_URL" >"$metaf" 2>"$errf" &
	cpid=$!
	echo "$cpid" >"$TMPDIR/$port.curlpid"
	wait "$cpid"
	rc=$?
	rm -f "$TMPDIR/$port.curlpid"
	return "$rc"
}

run_download() {
	port="$1"
	proxy="${PROXY_IP}:${port}"
	metaf="$TMPDIR/$port.dmeta"
	progf="$TMPDIR/$port.prog"
	: >"$metaf"; : >"$progf"

	# Keep stdout for -w summary; response body goes to /dev/null (zero disk use).
	curl --show-error --location --socks5-hostname "$proxy" \
		--connect-timeout 10 -m "$DL_TIMEOUT" \
		-o /dev/null \
		-w "%{http_code}|%{time_connect}|%{time_starttransfer}|%{size_download}|%{speed_download}|%{time_total}\n" \
		"$DL_URL" >"$metaf" 2>"$progf" &
	cpid=$!
	echo "$cpid" >"$TMPDIR/$port.curlpid"
	wait "$cpid"
	rc=$?
	rm -f "$TMPDIR/$port.curlpid"
	return "$rc"
}

worker() {
	port="$1"
	exit_ip="-"
	flips=0
	ok=0
	fail=0
	http="-"
	conn_ms="-"
	ttfb_ms="-"
	dl_info="-"
	speed="-"
	last_err="starting"
	round=0

	write_state "$port" "INIT" "$exit_ip" "$flips" "$ok" "$fail" "$http" "$conn_ms" "$ttfb_ms" "$dl_info" "$speed" "$last_err"

	while :; do
		round=$((round + 1))

		# --- Connect / Exit-IP test ---
		if [ "$MODE" = "connect" ] || [ "$MODE" = "both" ]; then
			write_state "$port" "CONN" "$exit_ip" "$flips" "$ok" "$fail" "$http" "$conn_ms" "$ttfb_ms" "$dl_info" "$speed" "-"
			if run_connect "$port"; then
				rc=0
			else
				rc=$?
			fi
			meta="$(cat "$TMPDIR/$port.cmeta" 2>/dev/null)"
			http="$(printf "%s" "$meta" | cut -d'|' -f1)"
			tc="$(printf "%s" "$meta" | cut -d'|' -f2)"
			tt="$(printf "%s" "$meta" | cut -d'|' -f3)"
			[ -n "$http" ] || http="000"
			conn_ms="$(fmt_ms "${tc:-0}")"
			ttfb_ms="$(fmt_ms "${tt:-0}")"
			new_ip="$(tr -d ' \t\r\n' <"$TMPDIR/$port.ip" 2>/dev/null)"

			if [ "$rc" -eq 0 ] && [ "$http" -ge 200 ] 2>/dev/null && [ "$http" -lt 400 ] 2>/dev/null && [ -n "$new_ip" ]; then
				ok=$((ok + 1))
				if [ "$exit_ip" != "-" ] && [ "$new_ip" != "$exit_ip" ]; then
					flips=$((flips + 1))
					last_err="IP_FLIP:${exit_ip}->${new_ip}"
				else
					last_err="OK"
				fi
				exit_ip="$new_ip"
			else
				fail=$((fail + 1))
				emsg="$(grep 'curl:' "$TMPDIR/$port.cerr" 2>/dev/null | tail -n 1 | sed 's/^curl: *//')"
				[ -n "$emsg" ] || emsg="rc=$rc http=$http"
				last_err="$(printf "%s" "$emsg" | tr '|' '/' | cut -c1-34)"
			fi
		fi

		# --- Sustained download test ---
		if [ "$MODE" = "download" ] || [ "$MODE" = "both" ]; then
			write_state "$port" "DL" "$exit_ip" "$flips" "$ok" "$fail" "$http" "$conn_ms" "$ttfb_ms" "0%" "..." "-"
			if run_download "$port"; then
				rc=0
			else
				rc=$?
			fi
			meta="$(cat "$TMPDIR/$port.dmeta" 2>/dev/null)"
			http="$(printf "%s" "$meta" | cut -d'|' -f1)"
			tc="$(printf "%s" "$meta" | cut -d'|' -f2)"
			tt="$(printf "%s" "$meta" | cut -d'|' -f3)"
			sz="$(printf "%s" "$meta" | cut -d'|' -f4)"
			sp="$(printf "%s" "$meta" | cut -d'|' -f5)"
			[ -n "$http" ] || http="000"
			conn_ms="$(fmt_ms "${tc:-0}")"
			ttfb_ms="$(fmt_ms "${tt:-0}")"
			dl_info="$(fmt_bytes "${sz:-0}")"
			speed="$(fmt_speed "${sp:-0}")"

			if [ "$rc" -eq 0 ] && [ "$http" -ge 200 ] 2>/dev/null && [ "$http" -lt 400 ] 2>/dev/null; then
				ok=$((ok + 1))
				last_err="OK"
			else
				fail=$((fail + 1))
				emsg="$(tr '\r' '\n' <"$TMPDIR/$port.prog" 2>/dev/null | grep 'curl:' | tail -n 1 | sed 's/^curl: *//')"
				[ -n "$emsg" ] || emsg="rc=$rc http=$http"
				last_err="$(printf "%s" "$emsg" | tr '|' '/' | cut -c1-34)"
			fi
		fi

		# Check round limit
		if [ "$COUNT" -gt 0 ] && [ "$round" -ge "$COUNT" ]; then
			write_state "$port" "DONE" "$exit_ip" "$flips" "$ok" "$fail" "$http" "$conn_ms" "$ttfb_ms" "$dl_info" "$speed" "$last_err"
			touch "$TMPDIR/$port.done"
			break
		fi

		write_state "$port" "WAIT" "$exit_ip" "$flips" "$ok" "$fail" "$http" "$conn_ms" "$ttfb_ms" "$dl_info" "$speed" "$last_err"
		sleep "$INTERVAL"
	done
}

# Read live progress from curl's progress meter while a port is in DL phase
live_dl_progress() {
	port="$1"
	progf="$TMPDIR/$port.prog"
	[ -s "$progf" ] || { printf "0%%|..."; return; }
	tr '\r' '\n' <"$progf" 2>/dev/null | awk '
		/^[[:space:]]*[0-9]+/ && NF >= 12 { line = $0 }
		END {
			if (line == "") { print "0%|..."; exit }
			split(line, a, /[[:space:]]+/)
			# Handle optional leading whitespace
			off = (a[1] == "") ? 1 : 0
			pct = a[1+off]
			rcvd = a[4+off]
			cur = a[12+off]
			if (cur == "" || cur == "--:--:--") cur = a[7+off]
			printf "%s%% %s|%s/s", pct, rcvd, cur
		}'
}

render() {
	elapsed=$(( $(date +%s) - START_TS ))
	if [ "$IS_TTY" -eq 1 ]; then
		printf "\033[H\033[J"
	else
		printf "\n--- t=%ss ---\n" "$elapsed"
	fi
	printf "wgpool live test | ip=%s | mode=%s | elapsed=%ss | Ctrl-C to stop\n" \
		"$PROXY_IP" "$MODE" "$elapsed"
	if [ "$MODE" != "connect" ]; then
		printf "dl_url=%s (timeout=%ss)\n" "$DL_URL" "$DL_TIMEOUT"
	fi
	printf "\n"
	printf "%-7s %-6s %-16s %-5s %-7s %-5s %-7s %-7s %-12s %-10s %s\n" \
		"PORT" "PHASE" "EXIT_IP" "FLIPS" "OK/BAD" "HTTP" "CONN" "TTFB" "DOWNLOAD" "SPEED" "NOTE"
	printf "%-7s %-6s %-16s %-5s %-7s %-5s %-7s %-7s %-12s %-10s %s\n" \
		"-------" "------" "----------------" "-----" "-------" "-----" "-------" "-------" "------------" "----------" "------------------------------"

	for port in $PORTS; do
		sf="$TMPDIR/$port.state"
		if [ ! -f "$sf" ]; then
			printf "%-7s %-6s\n" "$port" "INIT"
			continue
		fi
		line="$(cat "$sf" 2>/dev/null)"
		phase="$(printf "%s" "$line" | cut -d'|' -f1)"
		eip="$(printf "%s" "$line" | cut -d'|' -f2)"
		flp="$(printf "%s" "$line" | cut -d'|' -f3)"
		okc="$(printf "%s" "$line" | cut -d'|' -f4)"
		badc="$(printf "%s" "$line" | cut -d'|' -f5)"
		htp="$(printf "%s" "$line" | cut -d'|' -f6)"
		cms="$(printf "%s" "$line" | cut -d'|' -f7)"
		tms="$(printf "%s" "$line" | cut -d'|' -f8)"
		dli="$(printf "%s" "$line" | cut -d'|' -f9)"
		spd="$(printf "%s" "$line" | cut -d'|' -f10)"
		err="$(printf "%s" "$line" | cut -d'|' -f11)"

		if [ "$phase" = "DL" ]; then
			lp="$(live_dl_progress "$port")"
			dli="$(printf "%s" "$lp" | cut -d'|' -f1)"
			spd="$(printf "%s" "$lp" | cut -d'|' -f2)"
		fi

		printf "%-7s %-6s %-16s %-5s %-7s %-5s %-7s %-7s %-12s %-10s %s\n" \
			"$port" "$phase" "$eip" "$flp" "${okc}/${badc}" "$htp" "$cms" "$tms" "$dli" "$spd" "$err"
	done
}

cleanup() {
	[ "$CLEANED" -eq 1 ] && return
	CLEANED=1
	for f in "$TMPDIR"/*.curlpid; do
		[ -f "$f" ] || continue
		pid="$(cat "$f" 2>/dev/null)"
		[ -n "$pid" ] && kill "$pid" 2>/dev/null || true
	done
	for f in "$TMPDIR"/*.wpid; do
		[ -f "$f" ] || continue
		pid="$(cat "$f" 2>/dev/null)"
		[ -n "$pid" ] && kill "$pid" 2>/dev/null || true
	done
	wait 2>/dev/null || true
	render
	rm -rf "$TMPDIR"
}

trap 'cleanup; exit 0' INT TERM
trap 'cleanup' EXIT

IS_TTY=0
[ -t 1 ] && IS_TTY=1
START_TS="$(date +%s)"

# Launch all port workers simultaneously
for port in $PORTS; do
	worker "$port" &
	echo "$!" >"$TMPDIR/$port.wpid"
done

# Live display loop
while :; do
	render
	all_done=1
	for port in $PORTS; do
		if [ ! -f "$TMPDIR/$port.done" ]; then
			all_done=0
			break
		fi
	done
	if [ "$COUNT" -gt 0 ] && [ "$all_done" -eq 1 ]; then
		break
	fi
	sleep 1
done
