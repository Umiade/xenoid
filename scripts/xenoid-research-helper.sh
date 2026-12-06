#!/bin/sh
# Engine-host helper for Xenoid research operations:
#   - Host capability probing (privilege, tc/netem/tbf, tcpdump, owned interfaces)
#   - Explicit owned host interface resolution (xph<tag>, container veth on xbr<tag>, xbr<tag>)
#   - Host-only tc netem/tbf network shaping (latency/jitter/loss/bandwidth/offline/clear)
#   - Host-only tcpdump capture with zero guest footprint, bounded duration/size,
#     anti-PID-reuse process verification, and atomic finalized PCAP output.
#
# Runs strictly on the Docker engine host (Linux host, Colima VM, or SSH engine host).
# Never enters the Android container network namespace.

set -eu
umask 077

SCHEMA_CAPABILITY="dev.xenoid.research-capabilities/v1"
SCHEMA_INTERFACE="dev.xenoid.research-interface/v1"
SCHEMA_SHAPING="dev.xenoid.network-shaping/v1"
SCHEMA_CAPTURE="dev.xenoid.capture/v1"

RUN_ROOT="/run/xenoid/research"
PCAP_ROOT="${RUN_ROOT}/pcap"
SHAPE_ROOT="${RUN_ROOT}/shaping"

json_escape() {
    printf '%s' "$1" | awk '
        BEGIN { ORS="" }
        {
            if (NR > 1) printf "\\n"
            gsub(/\\/, "\\\\")
            gsub(/"/, "\\\"")
            gsub(/\r/, "\\r")
            gsub(/\t/, "\\t")
            printf "%s", $0
        }
    '
}

json_error() {
    _schema="$1"
    _code="$2"
    _msg="${3:-}"
    _extra="${4:-}"
    _escaped_code="$(json_escape "$_code")"
    printf '{"ok":false,"schema":"%s","error":"%s","errorCode":"%s"' "$_schema" "$_escaped_code" "$_escaped_code"
    if [ -n "$_msg" ]; then
        printf ',"message":"%s"' "$(json_escape "$_msg")"
    fi
    if [ -n "$_extra" ]; then
        printf ',%s' "$_extra"
    fi
    printf '}\n'
}

is_valid_tag() {
    case "$1" in
        [0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f])
            return 0
            ;;
        *)
            return 1
            ;;
    esac
}

is_valid_capture_id() {
    case "$1" in
        ""|*[!0-9a-f]*)
            return 1
            ;;
    esac
    _len=${#1}
    [ "$_len" -ge 16 ] && [ "$_len" -le 32 ]
}

is_valid_container_id() {
    case "$1" in
        ""|*[!0-9a-f]*)
            return 1
            ;;
    esac
    _len=${#1}
    [ "$_len" -eq 64 ]
}

is_nonneg_int() {
    case "$1" in
        "0")
            return 0
            ;;
        ""|0*|*[!0-9]*)
            return 1
            ;;
        *)
            return 0
            ;;
    esac
}

is_valid_loss() {
    printf '%s\n' "$1" | awk '
        /^(0|[1-9][0-9]*)(\.[0-9]{1,3})?$/ {
            v = $1 + 0
            if (v >= 0 && v <= 100) exit 0
        }
        { exit 1 }
    '
}

validate_bpf_filter() {
    _bpf="$1"
    if [ -z "$_bpf" ]; then
        return 0
    fi
    if [ "${#_bpf}" -gt 256 ]; then
        return 1
    fi
    # Reject shell metacharacters, newlines, control chars, or flags starting with '-'
    printf '%s' "$_bpf" | awk '
        BEGIN { ok = 1 }
        {
            if (NR > 1) { ok = 0; exit 1 }
            if ($0 ~ /[^A-Za-z0-9_.:\/() \t!=<>-]/) { ok = 0; exit 1 }
            n = split($0, toks, /[ \t]+/)
            for (i = 1; i <= n; i++) {
                if (toks[i] == "") continue
                if (substr(toks[i], 1, 1) == "-") { ok = 0; exit 1 }
            }
        }
        END { exit(ok ? 0 : 1) }
    '
}

require_root() {
    _schema="$1"
    if [ "$(id -u)" -ne 0 ]; then
        json_error "$_schema" "host_privilege_required" "engine-host root privilege is required" '"capability":"host_root"'
        exit 1
    fi
}

find_tool() {
    _name="$1"
    for _dir in /usr/sbin /usr/bin /sbin /bin; do
        if [ -f "${_dir}/${_name}" ] && [ -x "${_dir}/${_name}" ]; then
            printf '%s' "${_dir}/${_name}"
            return 0
        fi
    done
    command -v "$_name" 2>/dev/null || return 1
}

ensure_private_dir() {
    _dir="$1"
    if [ -L "$_dir" ]; then
        return 1
    fi
    if [ ! -d "$_dir" ]; then
        mkdir -p "$_dir"
    fi
    if [ -L "$_dir" ] || [ ! -d "$_dir" ]; then
        return 1
    fi
    chown 0:0 "$_dir" 2>/dev/null || true
    chmod 0700 "$_dir"
    return 0
}

ensure_run_dirs() {
    _schema="$1"
    if [ -L "/run/xenoid" ]; then
        json_error "$_schema" "unsafe_runtime_directory" "/run/xenoid must not be a symlink"
        exit 1
    fi
    mkdir -p /run/xenoid
    chmod 0755 /run/xenoid 2>/dev/null || true
    if ! ensure_private_dir "$RUN_ROOT" || ! ensure_private_dir "$PCAP_ROOT" || ! ensure_private_dir "$SHAPE_ROOT"; then
        json_error "$_schema" "unsafe_runtime_directory" "failed to prepare private research runtime directory"
        exit 1
    fi
}

iface_exists() {
    _if="$1"
    case "$_if" in
        ""|*/*|*[!A-Za-z0-9._-]*)
            return 1
            ;;
    esac
    [ -d "/sys/class/net/${_if}" ] && [ ! -L "/sys/class/net/${_if}/.." ]
}

iface_operstate() {
    _if="$1"
    if [ -r "/sys/class/net/${_if}/operstate" ]; then
        tr -d '\r\n' < "/sys/class/net/${_if}/operstate"
    else
        printf 'unknown'
    fi
}

iface_master() {
    _if="$1"
    if [ -L "/sys/class/net/${_if}/master" ]; then
        _target="$(readlink "/sys/class/net/${_if}/master" 2>/dev/null || true)"
        basename "$_target"
    fi
}

find_container_veth() {
    _tag="$1"
    _cid="$2"
    _bridge="xbr${_tag}"
    if ! iface_exists "$_bridge"; then
        return 1
    fi
    _peer_idx=""
    if [ -n "$_cid" ] && is_valid_container_id "$_cid"; then
        _docker="$(find_tool docker || true)"
        if [ -n "$_docker" ]; then
            _pid="$("$_docker" inspect -f '{{.State.Pid}}' "$_cid" 2>/dev/null || true)"
            if is_nonneg_int "$_pid" && [ "$_pid" -gt 1 ] && [ -r "/proc/${_pid}/ns/net" ]; then
                _nsenter="$(find_tool nsenter || true)"
                _ip="$(find_tool ip || true)"
                if [ -n "$_nsenter" ] && [ -n "$_ip" ]; then
                    # Query container netns link peer index via netlink (never mounts or reads container /sys).
                    _peer_idx="$("$_nsenter" -t "$_pid" -n -- "$_ip" -o link show eth0 2>/dev/null | awk 'match($0, /@if[0-9]+:/) { s = substr($0, RSTART + 3, RLENGTH - 4); print s; exit }' || true)"
                fi
            fi
        fi
    fi

    if is_nonneg_int "$_peer_idx" && [ "$_peer_idx" -gt 0 ]; then
        for _entry in /sys/class/net/*; do
            [ -e "$_entry" ] || continue
            _name="$(basename "$_entry")"
            [ -r "${_entry}/ifindex" ] || continue
            _idx="$(tr -d '\r\n' < "${_entry}/ifindex")"
            if [ "$_idx" = "$_peer_idx" ] && [ "$(iface_master "$_name")" = "$_bridge" ]; then
                printf '%s' "$_name"
                return 0
            fi
        done
    fi

    # Fallback: single veth member attached to the instance's dedicated bridge xbr<tag>
    _found=""
    _count=0
    if [ -d "/sys/class/net/${_bridge}/brif" ]; then
        for _member in "/sys/class/net/${_bridge}/brif"/*; do
            [ -e "$_member" ] || continue
            _mname="$(basename "$_member")"
            _found="$_mname"
            _count=$((_count + 1))
        done
    fi
    if [ "$_count" -eq 1 ] && [ -n "$_found" ] && iface_exists "$_found"; then
        printf '%s' "$_found"
        return 0
    fi
    return 1
}

resolve_owned_interface() {
    _tag="$1"
    _spec="$2"
    _cid="$3"
    _host_veth="xph${_tag}"
    _bridge="xbr${_tag}"
    _container_veth="$(find_container_veth "$_tag" "$_cid" || true)"

    RESOLVED_IFACE=""
    RESOLVED_KIND=""
    RESOLVED_STATE=""

    case "$_spec" in
        ""|"auto")
            if iface_exists "$_host_veth"; then
                RESOLVED_IFACE="$_host_veth"
                RESOLVED_KIND="host_veth"
            elif [ -n "$_container_veth" ] && iface_exists "$_container_veth"; then
                RESOLVED_IFACE="$_container_veth"
                RESOLVED_KIND="container_veth"
            elif iface_exists "$_bridge"; then
                RESOLVED_IFACE="$_bridge"
                RESOLVED_KIND="bridge"
            else
                return 2
            fi
            ;;
        "host_veth")
            if iface_exists "$_host_veth"; then
                RESOLVED_IFACE="$_host_veth"
                RESOLVED_KIND="host_veth"
            else
                return 2
            fi
            ;;
        "container_veth")
            if [ -n "$_container_veth" ] && iface_exists "$_container_veth"; then
                RESOLVED_IFACE="$_container_veth"
                RESOLVED_KIND="container_veth"
            else
                return 2
            fi
            ;;
        "bridge")
            if iface_exists "$_bridge"; then
                RESOLVED_IFACE="$_bridge"
                RESOLVED_KIND="bridge"
            else
                return 2
            fi
            ;;
        *)
            # Explicit interface name MUST match one of this instance's verified owned interfaces.
            if [ "$_spec" = "$_host_veth" ]; then
                if ! iface_exists "$_host_veth"; then return 2; fi
                RESOLVED_IFACE="$_host_veth"
                RESOLVED_KIND="host_veth"
            elif [ "$_spec" = "$_bridge" ]; then
                if ! iface_exists "$_bridge"; then return 2; fi
                RESOLVED_IFACE="$_bridge"
                RESOLVED_KIND="bridge"
            elif [ -n "$_container_veth" ] && [ "$_spec" = "$_container_veth" ]; then
                if ! iface_exists "$_container_veth"; then return 2; fi
                RESOLVED_IFACE="$_container_veth"
                RESOLVED_KIND="container_veth"
            else
                return 3
            fi
            ;;
    esac
    RESOLVED_STATE="$(iface_operstate "$RESOLVED_IFACE")"
    return 0
}

qdisc_supported() {
    _mod="$1"
    if [ -r /proc/modules ] && grep -q "^sch_${_mod}[[:space:]]" /proc/modules 2>/dev/null; then
        return 0
    fi
    _uname="$(uname -r 2>/dev/null || true)"
    if [ -n "$_uname" ] && [ -r "/lib/modules/${_uname}/modules.builtin" ] && grep -q "sch_${_mod}\.ko" "/lib/modules/${_uname}/modules.builtin" 2>/dev/null; then
        return 0
    fi
    if [ -n "$_uname" ] && [ -r "/lib/modules/${_uname}/modules.dep" ] && grep -q "sch_${_mod}\.ko" "/lib/modules/${_uname}/modules.dep" 2>/dev/null; then
        return 0
    fi
    # Try modprobe -n when available
    _mp="$(find_tool modprobe || true)"
    if [ -n "$_mp" ] && "$_mp" -n "sch_${_mod}" >/dev/null 2>&1; then
        return 0
    fi
    # Check tc help support as final indicator on static/VM kernels without /lib/modules
    _tc="$(find_tool tc || true)"
    if [ -n "$_tc" ] && "$_tc" qdisc add "$_mod" help 2>&1 | grep -qi "Usage:.*${_mod}"; then
        return 0
    fi
    return 1
}

proc_start_ticks() {
    _pid="$1"
    if [ ! -r "/proc/${_pid}/stat" ]; then
        return 1
    fi
    # Extract field 22 (starttime) after the closing ')' of comm to handle spaces in comm.
    awk '
        {
            idx = index($0, ") ")
            if (idx == 0) exit 1
            rest = substr($0, idx + 2)
            n = split(rest, f, /[ \t]+/)
            if (n < 20) exit 1
            print f[20]
        }
    ' "/proc/${_pid}/stat" 2>/dev/null
}

proc_is_expected_tcpdump() {
    _pid="$1"
    _expected_ticks="$2"
    _expected_iface="$3"
    if ! is_nonneg_int "$_pid" || [ "$_pid" -le 1 ]; then
        return 1
    fi
    if ! kill -0 "$_pid" 2>/dev/null; then
        return 1
    fi
    _ticks="$(proc_start_ticks "$_pid" || true)"
    if [ -z "$_ticks" ] || [ "$_ticks" != "$_expected_ticks" ]; then
        return 1
    fi
    if [ ! -r "/proc/${_pid}/cmdline" ]; then
        return 1
    fi
    _cmd="$(tr '\0' ' ' < "/proc/${_pid}/cmdline" 2>/dev/null || true)"
    case "$_cmd" in
        *tcpdump*" -i ${_expected_iface} "*)
            return 0
            ;;
        *)
            return 1
            ;;
    esac
}

proc_is_expected_watchdog() {
    _pid="$1"
    _expected_ticks="$2"
    if ! is_nonneg_int "$_pid" || [ "$_pid" -le 1 ]; then
        return 1
    fi
    if ! kill -0 "$_pid" 2>/dev/null; then
        return 1
    fi
    _ticks="$(proc_start_ticks "$_pid" || true)"
    [ -n "$_ticks" ] && [ "$_ticks" = "$_expected_ticks" ]
}

verify_pcap_magic() {
    _file="$1"
    if [ ! -f "$_file" ] || [ -L "$_file" ]; then
        return 1
    fi
    _sz="$(stat -c %s "$_file" 2>/dev/null || echo 0)"
    if [ "$_sz" -lt 24 ]; then
        return 1
    fi
    _magic="$(od -An -tx1 -N4 "$_file" 2>/dev/null | tr -d ' \t\r\n')"
    case "$_magic" in
        d4c3b2a1|a1b2c3d4|4d3cb2a1|a1b23c4d|0a0d0d0a)
            return 0
            ;;
        *)
            return 1
            ;;
    esac
}

file_sha256() {
    _file="$1"
    _sha="$(find_tool sha256sum || true)"
    if [ -z "$_sha" ]; then
        return 1
    fi
    "$_sha" "$_file" | awk '{ print $1 }'
}

read_kv_value() {
    _file="$1"
    _key="$2"
    if [ ! -f "$_file" ] || [ -L "$_file" ]; then
        return 1
    fi
    awk -F= -v k="$_key" '$1 == k { sub(/^[^=]*=/, ""); print; exit }' "$_file" 2>/dev/null
}

write_kv_atomic() {
    _dest="$1"
    _content="$2"
    _tmp="${_dest}.tmp.$$"
    rm -f "$_tmp"
    printf '%s' "$_content" > "$_tmp"
    chmod 0600 "$_tmp"
    sync "$_tmp" 2>/dev/null || sync 2>/dev/null || true
    mv -f "$_tmp" "$_dest"
}

finalize_capture_state() {
    _tag="$1"
    _meta="${PCAP_ROOT}/${_tag}.meta"
    if [ ! -f "$_meta" ] || [ -L "$_meta" ]; then
        return 1
    fi
    _cap_id="$(read_kv_value "$_meta" "CAPTURE_ID" || true)"
    _iface="$(read_kv_value "$_meta" "INTERFACE" || true)"
    _iface_kind="$(read_kv_value "$_meta" "INTERFACE_KIND" || true)"
    _bpf="$(read_kv_value "$_meta" "BPF" || true)"
    _max_mb="$(read_kv_value "$_meta" "MAX_MB" || echo 0)"
    _dur="$(read_kv_value "$_meta" "DURATION_SEC" || echo 0)"
    _started="$(read_kv_value "$_meta" "STARTED_AT" || echo 0)"
    _part="${PCAP_ROOT}/${_tag}.${_cap_id}.pcap.part"
    _part0="${_part}0"
    _final="${PCAP_ROOT}/${_tag}.${_cap_id}.pcap"

    _src_part=""
    if [ -f "$_part0" ] && [ ! -L "$_part0" ]; then
        _src_part="$_part0"
    elif [ -f "$_part" ] && [ ! -L "$_part" ]; then
        _src_part="$_part"
    fi
    if [ -n "$_src_part" ]; then
        chmod 0600 "$_src_part"
        sync "$_src_part" 2>/dev/null || sync 2>/dev/null || true
        mv -f "$_src_part" "$_final"
        rm -f "$_part" "$_part0" 2>/dev/null || true
        sync 2>/dev/null || true
    fi
    if [ ! -f "$_final" ] || [ -L "$_final" ]; then
        return 2
    fi
    chmod 0600 "$_final"
    if ! verify_pcap_magic "$_final"; then
        return 3
    fi
    _bytes="$(stat -c %s "$_final" 2>/dev/null || echo 0)"
    _digest="$(file_sha256 "$_final" || true)"
    if [ -z "$_digest" ]; then
        return 4
    fi
    _ended="$(date -u +%s)"
    write_kv_atomic "$_meta" "$(printf 'STATE=finalized\nCAPTURE_ID=%s\nTAG=%s\nINTERFACE=%s\nINTERFACE_KIND=%s\nBPF=%s\nMAX_MB=%s\nDURATION_SEC=%s\nSTARTED_AT=%s\nENDED_AT=%s\nPID=0\nSTART_TICKS=\nWATCHDOG_PID=0\nWATCHDOG_TICKS=\nFINAL_PATH=%s\nBYTES=%s\nSHA256=%s\n' \
        "$_cap_id" "$_tag" "$_iface" "$_iface_kind" "$_bpf" "$_max_mb" "$_dur" "$_started" "$_ended" "$_final" "$_bytes" "$_digest")"
    return 0
}

cmd_probe() {
    _tag=""
    _cid=""
    while [ "$#" -gt 0 ]; do
        case "$1" in
            --tag) _tag="${2:-}"; shift 2 ;;
            --container-id) _cid="${2:-}"; shift 2 ;;
            *) json_error "$SCHEMA_CAPABILITY" "invalid_arguments" "unknown argument"; exit 2 ;;
        esac
    done
    if ! is_valid_tag "$_tag"; then
        json_error "$SCHEMA_CAPABILITY" "capture_tag_invalid" "invalid instance resource tag"
        exit 2
    fi

    _uid="$(id -u)"
    _is_root="false"
    [ "$_uid" -eq 0 ] && _is_root="true"
    _tc="$(find_tool tc || true)"
    _tcpdump="$(find_tool tcpdump || true)"
    _ip="$(find_tool ip || true)"
    _sha="$(find_tool sha256sum || true)"
    _has_tc="false"; [ -n "$_tc" ] && _has_tc="true"
    _has_tcpdump="false"; [ -n "$_tcpdump" ] && _has_tcpdump="true"
    _has_ip="false"; [ -n "$_ip" ] && _has_ip="true"
    _has_sha="false"; [ -n "$_sha" ] && _has_sha="true"

    _has_netem="false"
    _has_tbf="false"
    if [ "$_has_tc" = "true" ]; then
        qdisc_supported netem && _has_netem="true" || true
        qdisc_supported tbf && _has_tbf="true" || true
    fi

    _host_veth="xph${_tag}"
    _bridge="xbr${_tag}"
    _container_veth="$(find_container_veth "$_tag" "$_cid" || true)"
    _host_veth_present="false"; iface_exists "$_host_veth" && _host_veth_present="true"
    _bridge_present="false"; iface_exists "$_bridge" && _bridge_present="true"
    _cveth_present="false"; [ -n "$_container_veth" ] && iface_exists "$_container_veth" && _cveth_present="true"

    _resolved=""
    _resolved_kind=""
    if resolve_owned_interface "$_tag" "auto" "$_cid"; then
        _resolved="$RESOLVED_IFACE"
        _resolved_kind="$RESOLVED_KIND"
    fi

    printf '{"ok":true,"schema":"%s","uid":%s,"isRoot":%s,"kernel":"%s","tools":{"tc":%s,"tcpdump":%s,"ip":%s,"sha256sum":%s},"qdisc":{"netem":%s,"tbf":%s},"interfaces":{"hostVeth":{"name":"%s","present":%s},"containerVeth":{"name":"%s","present":%s},"bridge":{"name":"%s","present":%s},"resolved":"%s","resolvedKind":"%s"}}\n' \
        "$SCHEMA_CAPABILITY" "$_uid" "$_is_root" "$(json_escape "$(uname -r 2>/dev/null || echo unknown)")" \
        "$_has_tc" "$_has_tcpdump" "$_has_ip" "$_has_sha" \
        "$_has_netem" "$_has_tbf" \
        "$(json_escape "$_host_veth")" "$_host_veth_present" \
        "$(json_escape "$_container_veth")" "$_cveth_present" \
        "$(json_escape "$_bridge")" "$_bridge_present" \
        "$(json_escape "$_resolved")" "$(json_escape "$_resolved_kind")"
}

cmd_resolve_interface() {
    _tag=""
    _spec="auto"
    _cid=""
    while [ "$#" -gt 0 ]; do
        case "$1" in
            --tag) _tag="${2:-}"; shift 2 ;;
            --interface) _spec="${2:-}"; shift 2 ;;
            --container-id) _cid="${2:-}"; shift 2 ;;
            *) json_error "$SCHEMA_INTERFACE" "invalid_arguments" "unknown argument"; exit 2 ;;
        esac
    done
    if ! is_valid_tag "$_tag"; then
        json_error "$SCHEMA_INTERFACE" "capture_tag_invalid" "invalid instance resource tag"
        exit 2
    fi
    _rc=0
    resolve_owned_interface "$_tag" "$_spec" "$_cid" || _rc=$?
    if [ "$_rc" -eq 3 ]; then
        json_error "$SCHEMA_INTERFACE" "interface_not_owned" "requested interface does not belong to this instance"
        exit 1
    elif [ "$_rc" -ne 0 ]; then
        json_error "$SCHEMA_INTERFACE" "interface_not_found" "no owned host network interface is currently present"
        exit 1
    fi
    printf '{"ok":true,"schema":"%s","tag":"%s","interface":"%s","interfaceKind":"%s","operstate":"%s"}\n' \
        "$SCHEMA_INTERFACE" "$_tag" "$(json_escape "$RESOLVED_IFACE")" "$(json_escape "$RESOLVED_KIND")" "$(json_escape "$RESOLVED_STATE")"
}

cmd_shape_apply() {
    _tag=""
    _profile="custom"
    _spec="auto"
    _cid=""
    _delay=0
    _jitter=0
    _loss="0"
    _rate=0
    _burst=0
    _tbf_latency=400
    _offline="false"

    while [ "$#" -gt 0 ]; do
        case "$1" in
            --tag) _tag="${2:-}"; shift 2 ;;
            --profile) _profile="${2:-}"; shift 2 ;;
            --interface) _spec="${2:-}"; shift 2 ;;
            --container-id) _cid="${2:-}"; shift 2 ;;
            --delay-ms) _delay="${2:-0}"; shift 2 ;;
            --jitter-ms) _jitter="${2:-0}"; shift 2 ;;
            --loss-pct) _loss="${2:-0}"; shift 2 ;;
            --rate-kbps) _rate="${2:-0}"; shift 2 ;;
            --burst-bytes) _burst="${2:-0}"; shift 2 ;;
            --tbf-latency-ms) _tbf_latency="${2:-400}"; shift 2 ;;
            --offline) _offline="true"; shift 1 ;;
            *) json_error "$SCHEMA_SHAPING" "invalid_arguments" "unknown argument"; exit 2 ;;
        esac
    done

    if ! is_valid_tag "$_tag"; then
        json_error "$SCHEMA_SHAPING" "capture_tag_invalid" "invalid instance resource tag"
        exit 2
    fi
    if ! is_nonneg_int "$_delay" || [ "$_delay" -gt 10000 ]; then
        json_error "$SCHEMA_SHAPING" "network_profile_delayMs_invalid" "delayMs out of range"
        exit 2
    fi
    if ! is_nonneg_int "$_jitter" || [ "$_jitter" -gt 5000 ]; then
        json_error "$SCHEMA_SHAPING" "network_profile_jitterMs_invalid" "jitterMs out of range"
        exit 2
    fi
    if [ "$_jitter" -gt 0 ] && [ "$_delay" -eq 0 ]; then
        json_error "$SCHEMA_SHAPING" "network_profile_jitter_requires_delay" "jitterMs requires delayMs > 0"
        exit 2
    fi
    if ! is_valid_loss "$_loss"; then
        json_error "$SCHEMA_SHAPING" "network_profile_lossPct_invalid" "lossPct out of range"
        exit 2
    fi
    if ! is_nonneg_int "$_rate" || [ "$_rate" -gt 10000000 ]; then
        json_error "$SCHEMA_SHAPING" "network_profile_rateKbps_invalid" "rateKbps out of range"
        exit 2
    fi
    if ! is_nonneg_int "$_burst" || [ "$_burst" -gt 67108864 ]; then
        json_error "$SCHEMA_SHAPING" "network_profile_burst_invalid" "burstBytes out of range"
        exit 2
    fi
    if ! is_nonneg_int "$_tbf_latency" || [ "$_tbf_latency" -lt 1 ] || [ "$_tbf_latency" -gt 10000 ]; then
        json_error "$SCHEMA_SHAPING" "network_profile_tbfLatency_invalid" "tbfLatencyMs out of range"
        exit 2
    fi

    require_root "$SCHEMA_SHAPING"
    ensure_run_dirs "$SCHEMA_SHAPING"

    _tc="$(find_tool tc || true)"
    if [ -z "$_tc" ]; then
        json_error "$SCHEMA_SHAPING" "tc_missing" "iproute2 tc binary is not installed on engine host" '"capability":"tc"'
        exit 1
    fi

    _rc=0
    resolve_owned_interface "$_tag" "$_spec" "$_cid" || _rc=$?
    if [ "$_rc" -eq 3 ]; then
        json_error "$SCHEMA_SHAPING" "interface_not_owned" "requested interface does not belong to this instance"
        exit 1
    elif [ "$_rc" -ne 0 ]; then
        json_error "$SCHEMA_SHAPING" "interface_not_found" "no owned host network interface is currently present"
        exit 1
    fi

    _iface="$RESOLVED_IFACE"
    _kind="$RESOLVED_KIND"

    _loss_nonzero="false"
    if awk -v l="$_loss" 'BEGIN { exit((l + 0) > 0 ? 0 : 1) }'; then
        _loss_nonzero="true"
    fi
    if awk -v l="$_loss" 'BEGIN { exit((l + 0) >= 100 ? 0 : 1) }'; then
        _offline="true"
    fi

    _need_netem="false"
    _need_tbf="false"
    if [ "$_offline" = "true" ]; then
        _need_netem="true"
    else
        if [ "$_delay" -gt 0 ] || [ "$_loss_nonzero" = "true" ]; then
            _need_netem="true"
        fi
        if [ "$_rate" -gt 0 ]; then
            _need_tbf="true"
        fi
    fi

    if [ "$_need_netem" = "false" ] && [ "$_need_tbf" = "false" ]; then
        _del_err="$("$_tc" qdisc del dev "$_iface" root 2>&1 || true)"
        case "$_del_err" in
            ""|*"No such file or directory"*|*"Cannot delete qdisc"*|*"RTNETLINK answers: No such file or directory"*)
                ;;
            *)
                json_error "$SCHEMA_SHAPING" "tc_qdisc_failed" "$_del_err"
                exit 1
                ;;
        esac
        rm -f "${SHAPE_ROOT}/${_tag}.meta"
        printf '{"ok":true,"schema":"%s","tag":"%s","interface":"%s","interfaceKind":"%s","cleared":true,"qdiscs":[],"profile":{"name":"normal","delayMs":0,"jitterMs":0,"lossPct":0.0,"rateKbps":0,"offline":false}}\n' \
            "$SCHEMA_SHAPING" "$_tag" "$(json_escape "$_iface")" "$(json_escape "$_kind")"
        return 0
    fi

    if [ "$_need_netem" = "true" ] && ! qdisc_supported netem; then
        json_error "$SCHEMA_SHAPING" "tc_netem_unsupported" "kernel sch_netem qdisc is unavailable on engine host" '"capability":"sch_netem"'
        exit 1
    fi
    if [ "$_need_tbf" = "true" ] && ! qdisc_supported tbf; then
        json_error "$SCHEMA_SHAPING" "tc_tbf_unsupported" "kernel sch_tbf qdisc is unavailable on engine host" '"capability":"sch_tbf"'
        exit 1
    fi

    # Clear existing root qdisc cleanly before installing the new hierarchy.
    "$_tc" qdisc del dev "$_iface" root >/dev/null 2>&1 || true

    _qdiscs=""
    if [ "$_offline" = "true" ]; then
        _err="$("$_tc" qdisc replace dev "$_iface" root handle 1: netem loss 100% 2>&1)" || {
            json_error "$SCHEMA_SHAPING" "tc_qdisc_failed" "$_err"
            exit 1
        }
        _qdiscs='"netem"'
    elif [ "$_need_netem" = "true" ] && [ "$_need_tbf" = "true" ]; then
        set -- "$_tc" qdisc replace dev "$_iface" root handle 1: netem
        if [ "$_delay" -gt 0 ]; then
            set -- "$@" delay "${_delay}ms"
            if [ "$_jitter" -gt 0 ]; then
                set -- "$@" "${_jitter}ms"
            fi
        fi
        if [ "$_loss_nonzero" = "true" ]; then
            set -- "$@" loss "${_loss}%"
        fi
        _err="$("$@" 2>&1)" || {
            json_error "$SCHEMA_SHAPING" "tc_qdisc_failed" "$_err"
            exit 1
        }
        if [ "$_burst" -eq 0 ]; then
            _burst=$((_rate * 125 / 10))
            [ "$_burst" -lt 32768 ] && _burst=32768
            [ "$_burst" -gt 4194304 ] && _burst=4194304
        fi
        _err="$("$_tc" qdisc add dev "$_iface" parent 1:1 handle 10: tbf rate "${_rate}kbit" burst "${_burst}" latency "${_tbf_latency}ms" 2>&1)" || {
            # Roll back netem root qdisc so no half-applied hierarchy remains.
            "$_tc" qdisc del dev "$_iface" root >/dev/null 2>&1 || true
            json_error "$SCHEMA_SHAPING" "tc_qdisc_failed" "$_err"
            exit 1
        }
        _qdiscs='"netem","tbf"'
    elif [ "$_need_netem" = "true" ]; then
        set -- "$_tc" qdisc replace dev "$_iface" root handle 1: netem
        if [ "$_delay" -gt 0 ]; then
            set -- "$@" delay "${_delay}ms"
            if [ "$_jitter" -gt 0 ]; then
                set -- "$@" "${_jitter}ms"
            fi
        fi
        if [ "$_loss_nonzero" = "true" ]; then
            set -- "$@" loss "${_loss}%"
        fi
        _err="$("$@" 2>&1)" || {
            json_error "$SCHEMA_SHAPING" "tc_qdisc_failed" "$_err"
            exit 1
        }
        _qdiscs='"netem"'
    elif [ "$_need_tbf" = "true" ]; then
        if [ "$_burst" -eq 0 ]; then
            _burst=$((_rate * 125 / 10))
            [ "$_burst" -lt 32768 ] && _burst=32768
            [ "$_burst" -gt 4194304 ] && _burst=4194304
        fi
        _err="$("$_tc" qdisc replace dev "$_iface" root handle 1: tbf rate "${_rate}kbit" burst "${_burst}" latency "${_tbf_latency}ms" 2>&1)" || {
            json_error "$SCHEMA_SHAPING" "tc_qdisc_failed" "$_err"
            exit 1
        }
        _qdiscs='"tbf"'
    fi

    write_kv_atomic "${SHAPE_ROOT}/${_tag}.meta" "$(printf 'PROFILE=%s\nINTERFACE=%s\nINTERFACE_KIND=%s\nDELAY_MS=%s\nJITTER_MS=%s\nLOSS_PCT=%s\nRATE_KBPS=%s\nBURST_BYTES=%s\nTBF_LATENCY_MS=%s\nOFFLINE=%s\nUPDATED_AT=%s\n' \
        "$_profile" "$_iface" "$_kind" "$_delay" "$_jitter" "$_loss" "$_rate" "$_burst" "$_tbf_latency" "$_offline" "$(date -u +%s)")"

    printf '{"ok":true,"schema":"%s","tag":"%s","interface":"%s","interfaceKind":"%s","cleared":false,"qdiscs":[%s],"profile":{"name":"%s","delayMs":%s,"jitterMs":%s,"lossPct":%s,"rateKbps":%s,"burstBytes":%s,"tbfLatencyMs":%s,"offline":%s}}\n' \
        "$SCHEMA_SHAPING" "$_tag" "$(json_escape "$_iface")" "$(json_escape "$_kind")" "$_qdiscs" \
        "$(json_escape "$_profile")" "$_delay" "$_jitter" "$_loss" "$_rate" "$_burst" "$_tbf_latency" "$_offline"
}

cmd_shape_clear() {
    _tag=""
    _spec="auto"
    _cid=""
    while [ "$#" -gt 0 ]; do
        case "$1" in
            --tag) _tag="${2:-}"; shift 2 ;;
            --interface) _spec="${2:-}"; shift 2 ;;
            --container-id) _cid="${2:-}"; shift 2 ;;
            *) json_error "$SCHEMA_SHAPING" "invalid_arguments" "unknown argument"; exit 2 ;;
        esac
    done
    cmd_shape_apply --tag "$_tag" --profile normal --interface "$_spec" --container-id "$_cid"
}

cmd_shape_status() {
    _tag=""
    _spec="auto"
    _cid=""
    while [ "$#" -gt 0 ]; do
        case "$1" in
            --tag) _tag="${2:-}"; shift 2 ;;
            --interface) _spec="${2:-}"; shift 2 ;;
            --container-id) _cid="${2:-}"; shift 2 ;;
            *) json_error "$SCHEMA_SHAPING" "invalid_arguments" "unknown argument"; exit 2 ;;
        esac
    done
    if ! is_valid_tag "$_tag"; then
        json_error "$SCHEMA_SHAPING" "capture_tag_invalid" "invalid instance resource tag"
        exit 2
    fi
    _tc="$(find_tool tc || true)"
    if [ -z "$_tc" ]; then
        json_error "$SCHEMA_SHAPING" "tc_missing" "iproute2 tc binary is not installed on engine host" '"capability":"tc"'
        exit 1
    fi
    _rc=0
    resolve_owned_interface "$_tag" "$_spec" "$_cid" || _rc=$?
    if [ "$_rc" -eq 3 ]; then
        json_error "$SCHEMA_SHAPING" "interface_not_owned" "requested interface does not belong to this instance"
        exit 1
    elif [ "$_rc" -ne 0 ]; then
        json_error "$SCHEMA_SHAPING" "interface_not_found" "no owned host network interface is currently present"
        exit 1
    fi
    _out="$("$_tc" qdisc show dev "$RESOLVED_IFACE" 2>&1 || true)"
    _active="false"
    case "$_out" in
        *netem*|*tbf*) _active="true" ;;
    esac
    _meta="${SHAPE_ROOT}/${_tag}.meta"
    _prof="normal"
    if [ -f "$_meta" ] && [ ! -L "$_meta" ]; then
        _prof="$(read_kv_value "$_meta" "PROFILE" || echo custom)"
    elif [ "$_active" = "true" ]; then
        _prof="external"
    fi
    printf '{"ok":true,"schema":"%s","tag":"%s","interface":"%s","interfaceKind":"%s","active":%s,"profileName":"%s","qdiscSummary":"%s"}\n' \
        "$SCHEMA_SHAPING" "$_tag" "$(json_escape "$RESOLVED_IFACE")" "$(json_escape "$RESOLVED_KIND")" \
        "$_active" "$(json_escape "$_prof")" "$(json_escape "$(printf '%s' "$_out" | tr '\n' ';' | cut -c1-400)")"
}

cmd_capture_start() {
    _tag=""
    _spec="auto"
    _cid=""
    _dur=60
    _max_mb=64
    _bpf=""
    _cap_id=""

    while [ "$#" -gt 0 ]; do
        case "$1" in
            --tag) _tag="${2:-}"; shift 2 ;;
            --interface) _spec="${2:-}"; shift 2 ;;
            --container-id) _cid="${2:-}"; shift 2 ;;
            --duration-sec) _dur="${2:-60}"; shift 2 ;;
            --max-mb) _max_mb="${2:-64}"; shift 2 ;;
            --bpf) _bpf="${2:-}"; shift 2 ;;
            --capture-id) _cap_id="${2:-}"; shift 2 ;;
            *) json_error "$SCHEMA_CAPTURE" "invalid_arguments" "unknown argument"; exit 2 ;;
        esac
    done

    if ! is_valid_tag "$_tag"; then
        json_error "$SCHEMA_CAPTURE" "capture_tag_invalid" "invalid instance resource tag"
        exit 2
    fi
    if ! is_valid_capture_id "$_cap_id"; then
        json_error "$SCHEMA_CAPTURE" "capture_id_invalid" "capture id must be 16-32 lowercase hex chars"
        exit 2
    fi
    if ! is_nonneg_int "$_dur" || [ "$_dur" -lt 1 ] || [ "$_dur" -gt 3600 ]; then
        json_error "$SCHEMA_CAPTURE" "capture_duration_invalid" "durationSec must be between 1 and 3600"
        exit 2
    fi
    if ! is_nonneg_int "$_max_mb" || [ "$_max_mb" -lt 1 ] || [ "$_max_mb" -gt 512 ]; then
        json_error "$SCHEMA_CAPTURE" "capture_max_mb_invalid" "maxMb must be between 1 and 512"
        exit 2
    fi
    if ! validate_bpf_filter "$_bpf"; then
        json_error "$SCHEMA_CAPTURE" "capture_bpf_invalid" "BPF filter contains forbidden syntax"
        exit 2
    fi

    require_root "$SCHEMA_CAPTURE"
    ensure_run_dirs "$SCHEMA_CAPTURE"

    _tcpdump="$(find_tool tcpdump || true)"
    if [ -z "$_tcpdump" ]; then
        json_error "$SCHEMA_CAPTURE" "tcpdump_missing" "tcpdump binary is not installed on engine host" '"capability":"tcpdump"'
        exit 1
    fi

    _rc=0
    resolve_owned_interface "$_tag" "$_spec" "$_cid" || _rc=$?
    if [ "$_rc" -eq 3 ]; then
        json_error "$SCHEMA_CAPTURE" "interface_not_owned" "requested interface does not belong to this instance"
        exit 1
    elif [ "$_rc" -ne 0 ]; then
        json_error "$SCHEMA_CAPTURE" "interface_not_found" "no owned host network interface is currently present"
        exit 1
    fi
    _iface="$RESOLVED_IFACE"
    _kind="$RESOLVED_KIND"

    _meta="${PCAP_ROOT}/${_tag}.meta"
    if [ -f "$_meta" ] && [ ! -L "$_meta" ]; then
        _old_state="$(read_kv_value "$_meta" "STATE" || true)"
        _old_pid="$(read_kv_value "$_meta" "PID" || echo 0)"
        _old_ticks="$(read_kv_value "$_meta" "START_TICKS" || true)"
        _old_iface="$(read_kv_value "$_meta" "INTERFACE" || true)"
        if [ "$_old_state" = "running" ] && proc_is_expected_tcpdump "$_old_pid" "$_old_ticks" "$_old_iface"; then
            json_error "$SCHEMA_CAPTURE" "capture_already_running" "a capture is already active for this instance" "\"pid\":${_old_pid}"
            exit 1
        fi
    fi

    _part="${PCAP_ROOT}/${_tag}.${_cap_id}.pcap.part"
    _part0="${_part}0"
    _log="${PCAP_ROOT}/${_tag}.${_cap_id}.stderr"
    rm -f "$_part" "$_part0" "$_log"
    : > "$_log"
    chmod 0600 "$_log"

    # Assemble tcpdump arguments without eval or shell splitting hazards.
    # -Z root retains root privileges so tcpdump can write/rotate inside 0700 PCAP_ROOT.
    set -- "$_tcpdump" -U -n -Z root -i "$_iface" -s 0 -C "$_max_mb" -W 1 -w "$_part"
    if [ -n "$_bpf" ]; then
        # Split validated safe BPF tokens on whitespace (no globbing).
        set -f
        # shellcheck disable=SC2086
        set -- "$@" $_bpf
        set +f
    fi

    # Launch detached tcpdump with closed inherited fds so SSH never hangs.
    nohup "$@" </dev/null >/dev/null 2>"$_log" &
    _pid=$!

    sleep 0.3
    if ! kill -0 "$_pid" 2>/dev/null; then
        _detail="$(head -c 240 "$_log" 2>/dev/null | tr '\n' ' ' || true)"
        rm -f "$_part" "$_part0"
        json_error "$SCHEMA_CAPTURE" "capture_start_failed" "$_detail"
        exit 1
    fi
    _ticks="$(proc_start_ticks "$_pid" || true)"
    if [ -z "$_ticks" ] || ! proc_is_expected_tcpdump "$_pid" "$_ticks" "$_iface"; then
        kill -TERM "$_pid" 2>/dev/null || true
        rm -f "$_part" "$_part0"
        json_error "$SCHEMA_CAPTURE" "capture_process_verification_failed" "tcpdump process identity could not be verified"
        exit 1
    fi

    # Detached duration watchdog stops tcpdump after durationSec.
    (
        sleep "$_dur"
        if kill -0 "$_pid" 2>/dev/null; then
            _cur_ticks="$(proc_start_ticks "$_pid" 2>/dev/null || true)"
            if [ -n "$_cur_ticks" ] && [ "$_cur_ticks" = "$_ticks" ]; then
                kill -TERM "$_pid" 2>/dev/null || true
                sleep 1
                _cur_ticks="$(proc_start_ticks "$_pid" 2>/dev/null || true)"
                if [ -n "$_cur_ticks" ] && [ "$_cur_ticks" = "$_ticks" ]; then
                    kill -KILL "$_pid" 2>/dev/null || true
                fi
            fi
        fi
    ) </dev/null >/dev/null 2>&1 &
    _wpid=$!
    _wticks="$(proc_start_ticks "$_wpid" || true)"

    _started="$(date -u +%s)"
    write_kv_atomic "$_meta" "$(printf 'STATE=running\nCAPTURE_ID=%s\nTAG=%s\nINTERFACE=%s\nINTERFACE_KIND=%s\nBPF=%s\nMAX_MB=%s\nDURATION_SEC=%s\nSTARTED_AT=%s\nENDED_AT=0\nPID=%s\nSTART_TICKS=%s\nWATCHDOG_PID=%s\nWATCHDOG_TICKS=%s\nPART_PATH=%s\nFINAL_PATH=%s\nBYTES=0\nSHA256=\n' \
        "$_cap_id" "$_tag" "$_iface" "$_kind" "$_bpf" "$_max_mb" "$_dur" "$_started" "$_pid" "$_ticks" "$_wpid" "$_wticks" "$_part" "${PCAP_ROOT}/${_tag}.${_cap_id}.pcap")"

    printf '{"ok":true,"schema":"%s","state":"running","captureId":"%s","tag":"%s","interface":"%s","interfaceKind":"%s","pid":%s,"bpf":"%s","maxMb":%s,"durationSec":%s,"startedAt":%s,"guestFootprint":false}\n' \
        "$SCHEMA_CAPTURE" "$_cap_id" "$_tag" "$(json_escape "$_iface")" "$(json_escape "$_kind")" "$_pid" \
        "$(json_escape "$_bpf")" "$_max_mb" "$_dur" "$_started"
}

cmd_capture_status() {
    _tag=""
    while [ "$#" -gt 0 ]; do
        case "$1" in
            --tag) _tag="${2:-}"; shift 2 ;;
            *) json_error "$SCHEMA_CAPTURE" "invalid_arguments" "unknown argument"; exit 2 ;;
        esac
    done
    if ! is_valid_tag "$_tag"; then
        json_error "$SCHEMA_CAPTURE" "capture_tag_invalid" "invalid instance resource tag"
        exit 2
    fi
    _meta="${PCAP_ROOT}/${_tag}.meta"
    if [ ! -f "$_meta" ] || [ -L "$_meta" ]; then
        printf '{"ok":true,"schema":"%s","tag":"%s","state":"idle","running":false,"captureId":null,"bytes":0,"guestFootprint":false}\n' \
            "$SCHEMA_CAPTURE" "$_tag"
        return 0
    fi
    _state="$(read_kv_value "$_meta" "STATE" || echo idle)"
    _cap_id="$(read_kv_value "$_meta" "CAPTURE_ID" || true)"
    _iface="$(read_kv_value "$_meta" "INTERFACE" || true)"
    _kind="$(read_kv_value "$_meta" "INTERFACE_KIND" || true)"
    _bpf="$(read_kv_value "$_meta" "BPF" || true)"
    _max_mb="$(read_kv_value "$_meta" "MAX_MB" || echo 0)"
    _dur="$(read_kv_value "$_meta" "DURATION_SEC" || echo 0)"
    _pid="$(read_kv_value "$_meta" "PID" || echo 0)"
    _ticks="$(read_kv_value "$_meta" "START_TICKS" || true)"
    _part="${PCAP_ROOT}/${_tag}.${_cap_id}.pcap.part"
    _part0="${_part}0"
    _final="${PCAP_ROOT}/${_tag}.${_cap_id}.pcap"

    if [ "$_state" = "running" ]; then
        if proc_is_expected_tcpdump "$_pid" "$_ticks" "$_iface"; then
            _bytes=0
            if [ -f "$_part0" ] && [ ! -L "$_part0" ]; then
                _bytes="$(stat -c %s "$_part0" 2>/dev/null || echo 0)"
            elif [ -f "$_part" ] && [ ! -L "$_part" ]; then
                _bytes="$(stat -c %s "$_part" 2>/dev/null || echo 0)"
            fi
            printf '{"ok":true,"schema":"%s","tag":"%s","state":"running","running":true,"captureId":"%s","interface":"%s","interfaceKind":"%s","pid":%s,"bpf":"%s","maxMb":%s,"durationSec":%s,"bytes":%s,"guestFootprint":false}\n' \
                "$SCHEMA_CAPTURE" "$_tag" "$_cap_id" "$(json_escape "$_iface")" "$(json_escape "$_kind")" \
                "$_pid" "$(json_escape "$_bpf")" "$_max_mb" "$_dur" "$_bytes"
            return 0
        fi
        # Capture ended via duration watchdog or max-size cap: finalize atomically now.
        if finalize_capture_state "$_tag"; then
            _state="finalized"
        else
            _state="failed"
        fi
    fi

    _bytes="$(read_kv_value "$_meta" "BYTES" || echo 0)"
    _sha="$(read_kv_value "$_meta" "SHA256" || true)"
    printf '{"ok":true,"schema":"%s","tag":"%s","state":"%s","running":false,"captureId":"%s","interface":"%s","interfaceKind":"%s","bpf":"%s","maxMb":%s,"durationSec":%s,"bytes":%s,"sha256":"%s","enginePath":"%s","guestFootprint":false}\n' \
        "$SCHEMA_CAPTURE" "$_tag" "$(json_escape "$_state")" "$_cap_id" \
        "$(json_escape "$_iface")" "$(json_escape "$_kind")" "$(json_escape "$_bpf")" \
        "$_max_mb" "$_dur" "$_bytes" "$(json_escape "$_sha")" "$(json_escape "$_final")"
}

cmd_capture_stop() {
    _tag=""
    _want_id=""
    _purge="false"
    while [ "$#" -gt 0 ]; do
        case "$1" in
            --tag) _tag="${2:-}"; shift 2 ;;
            --capture-id) _want_id="${2:-}"; shift 2 ;;
            --purge) _purge="true"; shift 1 ;;
            *) json_error "$SCHEMA_CAPTURE" "invalid_arguments" "unknown argument"; exit 2 ;;
        esac
    done
    if ! is_valid_tag "$_tag"; then
        json_error "$SCHEMA_CAPTURE" "capture_tag_invalid" "invalid instance resource tag"
        exit 2
    fi
    require_root "$SCHEMA_CAPTURE"

    _meta="${PCAP_ROOT}/${_tag}.meta"
    if [ ! -f "$_meta" ] || [ -L "$_meta" ]; then
        json_error "$SCHEMA_CAPTURE" "capture_not_found" "no capture state exists for this instance"
        exit 1
    fi
    _cap_id="$(read_kv_value "$_meta" "CAPTURE_ID" || true)"
    if [ -n "$_want_id" ] && [ "$_want_id" != "$_cap_id" ]; then
        json_error "$SCHEMA_CAPTURE" "capture_id_mismatch" "active capture id does not match requested capture id"
        exit 1
    fi

    _iface="$(read_kv_value "$_meta" "INTERFACE" || true)"
    _kind="$(read_kv_value "$_meta" "INTERFACE_KIND" || true)"
    _pid="$(read_kv_value "$_meta" "PID" || echo 0)"
    _ticks="$(read_kv_value "$_meta" "START_TICKS" || true)"
    _wpid="$(read_kv_value "$_meta" "WATCHDOG_PID" || echo 0)"
    _wticks="$(read_kv_value "$_meta" "WATCHDOG_TICKS" || true)"

    if proc_is_expected_watchdog "$_wpid" "$_wticks"; then
        kill -TERM "$_wpid" 2>/dev/null || true
    fi

    if proc_is_expected_tcpdump "$_pid" "$_ticks" "$_iface"; then
        kill -TERM "$_pid" 2>/dev/null || true
        _n=0
        while [ "$_n" -lt 60 ]; do
            if ! proc_is_expected_tcpdump "$_pid" "$_ticks" "$_iface"; then
                break
            fi
            sleep 0.05
            _n=$((_n + 1))
        done
        if proc_is_expected_tcpdump "$_pid" "$_ticks" "$_iface"; then
            kill -KILL "$_pid" 2>/dev/null || true
            sleep 0.1
        fi
    fi

    _frc=0
    finalize_capture_state "$_tag" || _frc=$?
    if [ "$_frc" -ne 0 ]; then
        json_error "$SCHEMA_CAPTURE" "capture_finalize_failed" "capture output file is missing or invalid PCAP"
        exit 1
    fi

    _final="${PCAP_ROOT}/${_tag}.${_cap_id}.pcap"
    _log="${PCAP_ROOT}/${_tag}.${_cap_id}.stderr"
    _bytes="$(read_kv_value "$_meta" "BYTES" || echo 0)"
    _sha="$(read_kv_value "$_meta" "SHA256" || true)"
    _dur="$(read_kv_value "$_meta" "DURATION_SEC" || echo 0)"
    _max_mb="$(read_kv_value "$_meta" "MAX_MB" || echo 0)"

    if [ "$_purge" = "true" ]; then
        rm -f "$_final" "$_log" "$_meta"
    fi

    printf '{"ok":true,"schema":"%s","state":"stopped","stopped":true,"captureId":"%s","tag":"%s","interface":"%s","interfaceKind":"%s","bytes":%s,"sha256":"%s","maxMb":%s,"durationSec":%s,"enginePath":"%s","purged":%s,"guestFootprint":false}\n' \
        "$SCHEMA_CAPTURE" "$_cap_id" "$_tag" "$(json_escape "$_iface")" "$(json_escape "$_kind")" \
        "$_bytes" "$(json_escape "$_sha")" "$_max_mb" "$_dur" "$(json_escape "$_final")" "$_purge"
}

cmd_capture_stream() {
    _tag=""
    _cap_id=""
    _max_bytes=536870912
    while [ "$#" -gt 0 ]; do
        case "$1" in
            --tag) _tag="${2:-}"; shift 2 ;;
            --capture-id) _cap_id="${2:-}"; shift 2 ;;
            --max-bytes) _max_bytes="${2:-536870912}"; shift 2 ;;
            *) exit 2 ;;
        esac
    done
    if ! is_valid_tag "$_tag" || ! is_valid_capture_id "$_cap_id" || ! is_nonneg_int "$_max_bytes"; then
        exit 2
    fi
    if [ "$(id -u)" -ne 0 ]; then
        printf 'host_privilege_required\n' >&2
        exit 1
    fi
    _final="${PCAP_ROOT}/${_tag}.${_cap_id}.pcap"
    if [ ! -f "$_final" ] || [ -L "$_final" ]; then
        printf 'capture_file_missing\n' >&2
        exit 1
    fi
    _sz="$(stat -c %s "$_final" 2>/dev/null || echo 0)"
    if [ "$_sz" -gt "$_max_bytes" ]; then
        printf 'capture_too_large\n' >&2
        exit 1
    fi
    cat -- "$_final"
}

cmd_capture_purge() {
    _tag=""
    _want_id=""
    while [ "$#" -gt 0 ]; do
        case "$1" in
            --tag) _tag="${2:-}"; shift 2 ;;
            --capture-id) _want_id="${2:-}"; shift 2 ;;
            *) json_error "$SCHEMA_CAPTURE" "invalid_arguments" "unknown argument"; exit 2 ;;
        esac
    done
    if ! is_valid_tag "$_tag"; then
        json_error "$SCHEMA_CAPTURE" "capture_tag_invalid" "invalid instance resource tag"
        exit 2
    fi
    require_root "$SCHEMA_CAPTURE"
    _meta="${PCAP_ROOT}/${_tag}.meta"
    if [ -f "$_meta" ] && [ ! -L "$_meta" ]; then
        _state="$(read_kv_value "$_meta" "STATE" || true)"
        _pid="$(read_kv_value "$_meta" "PID" || echo 0)"
        _ticks="$(read_kv_value "$_meta" "START_TICKS" || true)"
        _iface="$(read_kv_value "$_meta" "INTERFACE" || true)"
        _cap_id="$(read_kv_value "$_meta" "CAPTURE_ID" || true)"
        if [ "$_state" = "running" ] && proc_is_expected_tcpdump "$_pid" "$_ticks" "$_iface"; then
            json_error "$SCHEMA_CAPTURE" "capture_already_running" "stop active capture before purging"
            exit 1
        fi
        if [ -n "$_want_id" ] && [ "$_want_id" != "$_cap_id" ]; then
            json_error "$SCHEMA_CAPTURE" "capture_id_mismatch" "capture id mismatch"
            exit 1
        fi
        rm -f "${PCAP_ROOT}/${_tag}.${_cap_id}.pcap" "${PCAP_ROOT}/${_tag}.${_cap_id}.pcap.part" "${PCAP_ROOT}/${_tag}.${_cap_id}.pcap.part0" "${PCAP_ROOT}/${_tag}.${_cap_id}.stderr" "$_meta"
    fi
    printf '{"ok":true,"schema":"%s","tag":"%s","purged":true}\n' "$SCHEMA_CAPTURE" "$_tag"
}

if [ "$#" -lt 1 ]; then
    json_error "$SCHEMA_CAPABILITY" "usage_invalid" "subcommand required"
    exit 2
fi

_sub="$1"
shift

case "$_sub" in
    probe) cmd_probe "$@" ;;
    resolve-interface) cmd_resolve_interface "$@" ;;
    shape-apply) cmd_shape_apply "$@" ;;
    shape-clear) cmd_shape_clear "$@" ;;
    shape-status) cmd_shape_status "$@" ;;
    capture-start) cmd_capture_start "$@" ;;
    capture-status) cmd_capture_status "$@" ;;
    capture-stop) cmd_capture_stop "$@" ;;
    capture-stream) cmd_capture_stream "$@" ;;
    capture-purge) cmd_capture_purge "$@" ;;
    *)
        json_error "$SCHEMA_CAPABILITY" "usage_invalid" "unknown subcommand"
        exit 2
        ;;
esac
