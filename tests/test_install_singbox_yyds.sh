#!/usr/bin/env bash
# Run on Linux with Bash 4+, jq, curl, OpenSSL and the script's normal dependencies.
# ShellCheck cannot track definitions loaded from the installer or extracted heredocs.
# shellcheck disable=SC1090,SC2034,SC2120
set -Eeuo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
script="$root/install-singbox-yyds.sh"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

# The installer runs from a downloaded file, so its entry point stays
# unconditional. Source every definition except the final main invocation.
source <(sed '$d' "$script")
trap 'rm -rf "$tmp"' EXIT
[[ "$SCRIPT_VERSION" == "${SINGBOX_DEPLOY_VERSION:-latest}" ]] || { printf 'FAIL: dynamic script version\n' >&2; exit 1; }

fail(){ printf 'FAIL: %s\n' "$*" >&2; exit 1; }
extract_function(){
  awk -v name="$1" '$0 == name "(){" {inside=1} inside {print} inside && $0 == "}" {exit}' "$script"
}

# Exercise the interactive self-signed defaults with nounset enabled, then
# verify the shared profile check on explicit SNI values.
(
  unset SINGBOX_QUIC_TLS_MODE SINGBOX_QUIC_TLS_SERVER_NAME
  REALITY_CLIENT_PROFILE=cn
  for protocols in 2 3 '2 4'; do
    SINGBOX_PROTOCOLS="$protocols" select_protocols
    select_quic_tls <<< $'\n'
    [[ "$QUIC_TLS_MODE" == selfsigned && "$QUIC_TLS_SERVER_NAME" == www.apple.com && "$QUIC_TLS_INSECURE" == true ]] \
      || fail "self-signed TLS defaults for protocols $protocols"
  done

  for host in www.google.com cdn.fbcdn.net; do
    if ( SINGBOX_QUIC_TLS_MODE=selfsigned SINGBOX_QUIC_TLS_SERVER_NAME="$host" select_quic_tls ) 2>"$tmp/quic-error"; then
      fail "mainland profile accepted $host"
    fi
    grep -Fq "该 SNI 不适合中国大陆画像：$host" "$tmp/quic-error" || fail "missing SNI rejection for $host"
  done
  REALITY_CLIENT_PROFILE=global
  SINGBOX_QUIC_TLS_MODE=selfsigned SINGBOX_QUIC_TLS_SERVER_NAME=www.google.com select_quic_tls
  [[ "$QUIC_TLS_SERVER_NAME" == www.google.com ]] || fail 'global profile rejected the explicit SNI'
) >"$tmp/quic-output"

# Every protocol combination must produce exactly the selected inbounds. The
# SS-specific DNS rules must never leak into other protocol configurations.
SS_METHOD=2022-blake3-aes-128-gcm PSK_SS=test-ss PORT_SS=21001
PSK_HY2=test-hy2 PORT_HY2=21002 HY2_BBR_PROFILE=standard HY2_OBFS=salamander HY2_OBFS_PASSWORD=test-obfs
UUID_TUIC=00000000-0000-4000-8000-000000000003 PSK_TUIC=test-tuic PORT_TUIC=21003
REALITY_SNI=example.org REALITY_PRIVATE=test-private REALITY_SID=1234567890abcdef
UUID_REALITY=00000000-0000-4000-8000-000000000004 PORT_REALITY=21004
ANYTLS_USER=user-test ANYTLS_PSK=test-anytls PORT_ANYTLS=21005
LOW_RESOURCE_MODE=false
for ((mask=1; mask<32; mask++)); do
  ((mask & 1)) && ENABLE_SS=true || ENABLE_SS=false
  ((mask & 2)) && ENABLE_HY2=true || ENABLE_HY2=false
  ((mask & 4)) && ENABLE_TUIC=true || ENABLE_TUIC=false
  ((mask & 8)) && ENABLE_REALITY=true || ENABLE_REALITY=false
  ((mask & 16)) && ENABLE_ANYTLS=true || ENABLE_ANYTLS=false
  for SS_IP_MODE in auto prefer_ipv6 ipv6_only; do
    build_config "$tmp/config.json"
    jq -e --argjson ss "$ENABLE_SS" --argjson hy2 "$ENABLE_HY2" \
      --argjson tuic "$ENABLE_TUIC" --argjson reality "$ENABLE_REALITY" \
      --argjson anytls "$ENABLE_ANYTLS" --arg mode "$SS_IP_MODE" '
      (.inbounds | map(.tag)) as $tags
      | (($tags | index("ss-in") != null) == $ss)
        and (($tags | index("hy2-in") != null) == $hy2)
        and (($tags | index("tuic-in") != null) == $tuic)
        and (($tags | index("vless-reality-in") != null) == $reality)
        and (($tags | index("anytls-reality-in") != null) == $anytls)
        and ((.dns.servers | any(.tag == "ss-local-dns")) == ($ss and $mode != "auto"))
        and ((.route.rules | any(.action == "resolve")) == ($ss and $mode != "auto"))
        and ((.route.rules | any(.action == "reject")) == ($ss and $mode == "ipv6_only"))
    ' "$tmp/config.json" >/dev/null || fail "config mask=$mask mode=$SS_IP_MODE"
  done
done

# An exact line for any parent domain must match, but a similar-looking suffix
# or child of the requested name must not.
printf 'example.org\nother.net\n' >"$tmp/gfw.txt"
REALITY_CLIENT_PROFILE=cn REALITY_GFWLIST_CHECK=1 REALITY_GFWLIST_CACHE="$tmp/gfw.txt"
reality_host_in_gfwlist www.example.org || fail 'parent domain did not match'
if reality_host_in_gfwlist notexample.org; then fail 'substring matched'; fi
if reality_host_in_gfwlist example.org.evil; then fail 'unrelated parent matched'; fi
rp_list_flagged www.example.org "$tmp/gfw.txt" || fail 'shared domain matcher failed'
if rp_list_flagged notexample.org "$tmp/gfw.txt"; then fail 'shared domain substring matched'; fi

# Both standalone generated scripts receive identical canonical policy functions.
for kind in relay panel; do
  if [ "$kind" = relay ]; then start=RELAYEOF; else start=SBEOF; fi
  awk -v marker="$start" '$0 ~ "^  cat >.*" marker {inside=1;next} $0 == marker {inside=0} inside {print}' "$script" >"$tmp/$kind.sh"
  inject_reality_policy "$tmp/$kind.sh"
  bash -n "$tmp/$kind.sh" || fail "generated $kind syntax"
  grep -Fq 'rp_probe ()' "$tmp/$kind.sh" || fail "generated $kind lacks shared probe"
  grep -Fq 'rp_test_pool ()' "$tmp/$kind.sh" || fail "generated $kind lacks bounded comparison"
  if grep -Fq '# __REALITY_POLICY__' "$tmp/$kind.sh"; then fail "generated $kind still has injection placeholder"; fi
  if [ "$kind" = relay ]; then
    grep -Fq 'alpine_storage_preflight ()' "$tmp/$kind.sh" || fail 'generated relay lacks storage guard'
    if grep -Fq '# __ALPINE_STORAGE_PREFLIGHT__' "$tmp/$kind.sh"; then fail 'generated relay still has storage placeholder'; fi
  else
    grep -Fq 'bash "$CONFIG_DIR/deploy.sh" --add-protocols "$@"' "$tmp/$kind.sh" || fail 'panel cannot invoke append mode'
  fi
done

# Bulk state update keeps unrelated settings and safely writes empty values.
eval "$(extract_function set_state_many)"
CONFIG_DIR="$tmp/state"; STATE_PATH="$CONFIG_DIR/install-state.env"
mkdir -p "$CONFIG_DIR"
printf 'UNCHANGED=old\nREALITY_SNI=old.example\n' >"$STATE_PATH"
set_state_many REALITY_SNI new.example REALITY_TARGET_IP ''
( source "$STATE_PATH"; [[ "$UNCHANGED" == old && "$REALITY_SNI" == new.example && "$REALITY_TARGET_IP" == '' ]] ) || fail 'bulk state update'
[[ "$(grep -c '^REALITY_SNI=' "$STATE_PATH")" == 1 ]] || fail 'duplicate state key'

# Exercise incremental deployment using real config, state, exports and certificates.
(
  CONFIG_DIR="$tmp/append"; CONFIG_PATH="$CONFIG_DIR/config.json"; STATE_PATH="$CONFIG_DIR/install-state.env"
  BACKUP_DIR="$CONFIG_DIR/backups"; CERT_DIR="$CONFIG_DIR/certs"
  URI_PATH="$CONFIG_DIR/uris.txt"; MIHOMO_DIR="$CONFIG_DIR/mihomo"; RELAY_PATH="$CONFIG_DIR/relay.sh"
  mkdir -p "$MIHOMO_DIR"
  check_root(){ :; }; acquire_lock(){ :; }; port_in_use(){ return 1; }
  sleep(){ :; }; install_sb_panel(){ :; }; setup_reality_health_schedule(){ :; }
  generate_relay_installer(){ printf 'ss port %s\n' "$PORT_SS" >"$1"; }
  sing-box(){ [ "$1" = check ] && jq -e '.inbounds | length > 0' "$3" >/dev/null; }
  append_service(){
    if [ "$1" = restart ] && [ "${FAIL_RESTART:-0}" = 1 ]; then
      cmp -s "$CONFIG_PATH" "$CONFIG_DIR/rollback/config.json"
    fi
  }
  select_reality_sni(){ fail 'changed the existing Reality target'; }
  generate_reality_keys(){ fail 'rotated the existing Reality key'; }

  ENABLE_SS=false ENABLE_HY2=false ENABLE_TUIC=false ENABLE_REALITY=true ENABLE_ANYTLS=false
  REALITY_PUBLIC=old-public CONNECTION_HOST=server.example SS_IP_MODE=auto
  build_config "$CONFIG_PATH"
  jq '.route.rules += [{inbound:["vless-reality-in"],action:"reject"}] | .log.level = "error"' "$CONFIG_PATH" >"$CONFIG_DIR/original.json"
  cp "$CONFIG_DIR/original.json" "$CONFIG_PATH"
  save_state
  printf 'CUSTOM_STATE=keep\n' >>"$STATE_PATH"
  printf 'vless://original-link\n' >"$URI_PATH"
  printf '  - name: Original VLESS\n' >"$MIHOMO_DIR/vless.yaml"
  SINGBOX_SS_ROLE=落地 SINGBOX_SS_USE_DIALER_PROXY=n SINGBOX_SS_METHOD=1 SINGBOX_SS_IP_MODE=3
  SINGBOX_PORT_SS=22001 SINGBOX_PORT_HY2=22002 SINGBOX_PORT_TUIC=22003 SINGBOX_PORT_ANYTLS=22005
  SINGBOX_QUIC_TLS_MODE=selfsigned SINGBOX_QUIC_TLS_SERVER_NAME=www.apple.com
  main --add-protocols 1 2 5 >"$CONFIG_DIR/append-output"
  jq -e --slurpfile old "$CONFIG_DIR/original.json" '
    .log == $old[0].log and .outbounds == $old[0].outbounds
    and .inbounds[0] == $old[0].inbounds[0] and .inbounds[3].tls == .inbounds[0].tls
    and .route.rules[2:] == $old[0].route.rules
    and .route.rules[0].inbound == ["ss-in"] and .route.rules[1].strategy == "ipv6_only"
  ' "$CONFIG_PATH" >/dev/null || fail 'append replaced existing configuration or leaked SS rules'
  grep -Fxq 'CUSTOM_STATE=keep' "$STATE_PATH" || fail 'append discarded unrelated state'
  grep -Fxq 'vless://original-link' "$URI_PATH" || fail 'append changed existing VLESS link'
  grep -Fxq '  - name: Original VLESS' "$MIHOMO_DIR/vless.yaml" || fail 'append changed existing VLESS YAML'
  for scheme in ss hy2 anytls; do grep -q "^$scheme://" "$URI_PATH" || fail "append omitted $scheme URI"; done
  grep -Fxq 'ss port 22001' "$RELAY_PATH" || fail 'append SS did not generate relay'
  cert="$(jq -r '.inbounds[] | select(.type == "hysteria2") | .tls.certificate_path' "$CONFIG_PATH")"
  openssl x509 -in "$cert" -noout || fail 'new QUIC certificate missing'

  mkdir "$CONFIG_DIR/rollback"
  cp "$CONFIG_PATH" "$STATE_PATH" "$URI_PATH" "$CONFIG_DIR/rollback/"
  cp -R "$MIHOMO_DIR" "$CONFIG_DIR/rollback/"
  if ( SINGBOX_PORT_TUIC=22002 main --add-protocols 3 ) >"$CONFIG_DIR/append-output" 2>&1; then fail 'append accepted a duplicate listening port'; fi
  if ( main --add-protocols 2 ) >"$CONFIG_DIR/append-output" 2>&1; then fail 'append accepted an enabled protocol'; fi
  if ( FAIL_RESTART=1 main --add-protocols 3 ) >"$CONFIG_DIR/append-output" 2>&1; then fail 'append accepted a failed restart'; fi
  for file in config.json install-state.env uris.txt; do cmp -s "$CONFIG_DIR/$file" "$CONFIG_DIR/rollback/$file" || fail "append did not roll back $file"; done
  diff -r "$MIHOMO_DIR" "$CONFIG_DIR/rollback/mihomo" || fail 'append did not roll back Mihomo exports'
  main --add-protocols 3 >"$CONFIG_DIR/append-output"
  jq -e '([.inbounds[] | select(.type == "hysteria2" or .type == "tuic") | .tls] | length == 2 and .[0] == .[1])' "$CONFIG_PATH" >/dev/null || fail 'TUIC did not reuse HY2 TLS'
  grep -q '^tuic://' "$URI_PATH" || fail 'append omitted TUIC URI'
  grep -Fxq 'SS_IP_MODE=ipv6_only' "$STATE_PATH" || fail 'append reset original SS mode'

  # A deployment with no Reality protocol initializes one once and exports it.
  jq '.inbounds |= map(select(.type == "shadowsocks"))' "$CONFIG_PATH" >"$CONFIG_DIR/ss-only.json"
  mv "$CONFIG_DIR/ss-only.json" "$CONFIG_PATH"
  printf 'ENABLE_SS=true\nENABLE_HY2=false\nENABLE_TUIC=false\nENABLE_REALITY=false\nENABLE_ANYTLS=false\nCONNECTION_HOST=server.example\nSS_METHOD=aes-128-gcm\nPSK_SS=old-ss\nPORT_SS=22001\n' >"$STATE_PATH"
  rm -f "$URI_PATH"
  select_reality_client_profile(){ REALITY_CLIENT_PROFILE=global; }
  select_reality_sni(){ REALITY_SNI=new.example; REALITY_TARGET_IP=192.0.2.44; }
  generate_reality_keys(){ REALITY_PUBLIC=new-public; REALITY_PRIVATE=new-private; REALITY_SID=1234567890abcdef; }
  append_service(){ [ "$1" = active ] || fail 'append started a stopped service'; return 1; }
  SINGBOX_VLESS_ROLE=线路 SINGBOX_PORT_REALITY=22004 main --add-protocols 4 >"$CONFIG_DIR/append-output"
  jq -e '.inbounds[1].tls.reality.handshake.server == "192.0.2.44"' "$CONFIG_PATH" >/dev/null || fail 'append did not configure first Reality target'
  grep -q '^vless://.*sni=new.example.*pbk=new-public' "$URI_PATH" || fail 'append did not export VLESS'
  grep -q '^ss://' "$URI_PATH" || fail 'append did not rebuild missing SS link'
)

# Fully provisioned Debian installs should not run an expensive apt update.
OS=debian
apt-get(){ fail 'apt called although required dependencies are installed'; }
install_deps

# Atomic config switch restores the old file if post-install validation fails.
CONFIG_DIR="$tmp/atomic"; CONFIG_PATH="$CONFIG_DIR/config.json"; BACKUP_DIR="$CONFIG_DIR/backups"
mkdir -p "$BACKUP_DIR"
printf 'old\n' >"$CONFIG_PATH"
candidate="$CONFIG_DIR/.candidate.first"
printf 'new\n' >"$candidate"
sing-box(){ [[ "$3" != "$CONFIG_PATH" ]]; }
if install_config_atomic "$candidate"; then fail 'accepted failed post-install validation'; fi
[[ "$(cat "$CONFIG_PATH")" == old ]] || fail 'atomic rollback did not restore config'
candidate="$CONFIG_DIR/.candidate.second"
printf 'new\n' >"$candidate"
sing-box(){ return 0; }
install_config_atomic "$candidate"
[[ "$(cat "$CONFIG_PATH")" == new && ! -e "$candidate" ]] || fail 'atomic switch did not move candidate'

printf 'PASS: QUIC TLS selection, config combinations, protocol append and rollback, shared policy, state, atomic rollback\n'
