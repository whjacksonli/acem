#!/usr/bin/env bash
# certctl.sh - Linux 轻量级证书申请与自动续期脚本
# 功能：
#   1. 本地私有根 CA 管理 + 自签服务器证书签发（支持多域名 / 通配符 / IP SAN）
#   2. 90 天公共受信任证书申请（Let's Encrypt / ZeroSSL，Standalone 80 端口验证，基于 acme.sh）
#   3. 到期前自动续期（统一管理自签与 90 天证书）+ 一键 crontab 定时任务

set -euo pipefail

# 补全标准 PATH，确保在精简的 Linux cron 环境中可正常找到 openssl / socat / ss 等命令
export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:${PATH:-}"

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
SCRIPT_PATH="$SCRIPT_DIR/$(basename "$0")"
DEFAULT_CERT_DIR="${CERTCTL_DIR:-/etc/ssl/certctl}"
DEFAULT_RENEW_DAYS="${CERTCTL_RENEW_DAYS:-30}"
DEFAULT_SELFSIGNED_DAYS="${CERTCTL_SELFSIGNED_DAYS:-365}"
DEFAULT_CA_DAYS="${CERTCTL_CA_DAYS:-3650}"
DEFAULT_CA_CN="${CERTCTL_CA_CN:-Local Private Root CA}"
DEFAULT_KEY_TYPE="${CERTCTL_KEY_TYPE:-ec256}"
DEFAULT_CA_KEY_TYPE="${CERTCTL_CA_KEY_TYPE:-rsa4096}"
DEFAULT_HTTP_PORT="${CERTCTL_HTTP_PORT:-80}"
ACME_HOME="${ACME_HOME:-$HOME/.acme.sh}"

# ---------- 终端颜色（仅交互终端启用） ----------
if [ -t 1 ]; then
    C_RED='\033[0;31m'
    C_GREEN='\033[0;32m'
    C_YELLOW='\033[0;33m'
    C_BLUE='\033[0;34m'
    C_CYAN='\033[0;36m'
    C_DIM='\033[2m'
    C_BOLD='\033[1m'
    C_RESET='\033[0m'
else
    C_RED='' C_GREEN='' C_YELLOW='' C_BLUE='' C_CYAN='' C_DIM='' C_BOLD='' C_RESET=''
fi

log_info()  { printf "%s %b[INFO]%b  %s\n" "$(date '+%Y-%m-%d %H:%M:%S')" "$C_BLUE" "$C_RESET" "$*"; }
log_ok()    { printf "%s %b[OK]%b    %s\n" "$(date '+%Y-%m-%d %H:%M:%S')" "$C_GREEN" "$C_RESET" "$*"; }
log_warn()  { printf "%s %b[WARN]%b  %s\n" "$(date '+%Y-%m-%d %H:%M:%S')" "$C_YELLOW" "$C_RESET" "$*" >&2; }
log_error() { printf "%s %b[ERROR]%b %s\n" "$(date '+%Y-%m-%d %H:%M:%S')" "$C_RED" "$C_RESET" "$*" >&2; }
die()       { log_error "$*"; exit 1; }

require_cmd() {
    command -v "$1" >/dev/null 2>&1 || die "缺少依赖命令: ${1}，请先安装。"
}

# ---------- 通用工具函数 ----------

is_uint() {
    case "$1" in
        ''|*[!0-9]*) return 1 ;;
        *) return 0 ;;
    esac
}

is_ip_address() {
    local val="$1"
    if printf '%s\n' "$val" | grep -Eq '^[0-9]{1,3}(\.[0-9]{1,3}){3}$'; then
        return 0
    fi
    case "$val" in
        *:*) return 0 ;;
    esac
    return 1
}

sanitize_dir_name() {
    # 将通配符 *.example.com 转为 _wildcard_.example.com，其他特殊字符转为下划线
    printf '%s' "$1" | sed 's/^\*\./_wildcard_./g; s/[^A-Za-z0-9._-]/_/g'
}

generate_private_key() {
    local key_type="$1"
    local out_file="$2"
    (
        umask 077
        case "$key_type" in
            ec256|ecdsa)
                openssl ecparam -name prime256v1 -genkey -noout -out "$out_file"
                ;;
            ec384)
                openssl ecparam -name secp384r1 -genkey -noout -out "$out_file"
                ;;
            rsa2048)
                openssl genrsa -out "$out_file" 2048 2>/dev/null
                ;;
            rsa4096)
                openssl genrsa -out "$out_file" 4096 2>/dev/null
                ;;
            *)
                die "不支持的密钥类型: ${key_type}（可选: ec256, ec384, rsa2048, rsa4096）"
                ;;
        esac
        chmod 600 "$out_file"
    )
}

# 安全读取 meta.conf（不直接 source，避免命令注入）
load_meta() {
    local meta_file="$1"
    META_TYPE=""
    META_PRIMARY_DOMAIN=""
    META_DOMAINS=""
    META_KEY_TYPE=""
    META_DAYS=""
    META_CA=""
    META_EMAIL=""
    META_HTTP_PORT=""
    META_STAGING=""
    META_RENEW_DAYS=""
    META_CREATED_AT=""
    META_UPDATED_AT=""

    [ -f "$meta_file" ] || return 1
    local line key val
    while IFS= read -r line || [ -n "$line" ]; do
        case "$line" in
            ''|\#*) continue ;;
        esac
        key="${line%%=*}"
        val="${line#*=}"
        case "$key" in
            TYPE)           META_TYPE="$val" ;;
            PRIMARY_DOMAIN) META_PRIMARY_DOMAIN="$val" ;;
            DOMAINS)        META_DOMAINS="$val" ;;
            KEY_TYPE)       META_KEY_TYPE="$val" ;;
            DAYS)           META_DAYS="$val" ;;
            CA)             META_CA="$val" ;;
            EMAIL)          META_EMAIL="$val" ;;
            HTTP_PORT)      META_HTTP_PORT="$val" ;;
            STAGING)        META_STAGING="$val" ;;
            RENEW_DAYS)     META_RENEW_DAYS="$val" ;;
            CREATED_AT)     META_CREATED_AT="$val" ;;
            UPDATED_AT)     META_UPDATED_AT="$val" ;;
        esac
    done < "$meta_file"
}

write_meta() {
    local meta_file="$1"
    local now
    now="$(date '+%Y-%m-%d %H:%M:%S')"
    [ -n "$META_CREATED_AT" ] || META_CREATED_AT="$now"
    META_UPDATED_AT="$now"
    cat > "$meta_file" <<EOF
# Managed by certctl.sh - do not change key names
TYPE=$META_TYPE
PRIMARY_DOMAIN=$META_PRIMARY_DOMAIN
DOMAINS=$META_DOMAINS
KEY_TYPE=$META_KEY_TYPE
DAYS=$META_DAYS
CA=$META_CA
EMAIL=$META_EMAIL
HTTP_PORT=$META_HTTP_PORT
STAGING=$META_STAGING
RENEW_DAYS=$META_RENEW_DAYS
CREATED_AT=$META_CREATED_AT
UPDATED_AT=$META_UPDATED_AT
EOF
}

get_cert_enddate() {
    openssl x509 -in "$1" -noout -enddate 2>/dev/null | sed 's/^notAfter=//'
}

get_cert_subject() {
    openssl x509 -in "$1" -noout -subject 2>/dev/null | sed 's/^subject= *//'
}

get_cert_fingerprint() {
    openssl x509 -in "$1" -noout -fingerprint -sha256 2>/dev/null | sed 's/^.*=//'
}

# 计算证书剩余有效天数（优先 GNU date，兼容 python3 / BSD date）
get_cert_days_left() {
    local cert_file="$1"
    local end_str end_epoch now_epoch
    end_str="$(get_cert_enddate "$cert_file")"
    [ -n "$end_str" ] || { echo "?"; return; }

    now_epoch="$(date +%s)"
    end_epoch=""

    # Linux GNU date
    end_epoch="$(date -d "$end_str" +%s 2>/dev/null || true)"

    if [ -z "$end_epoch" ] && command -v python3 >/dev/null 2>&1; then
        end_epoch="$(python3 - "$end_str" <<'PY' 2>/dev/null || true
import sys, datetime
s = " ".join(sys.argv[1].split())
for fmt in ("%b %d %H:%M:%S %Y %Z", "%b %d %H:%M:%S %Y"):
    try:
        dt = datetime.datetime.strptime(s, fmt).replace(tzinfo=datetime.timezone.utc)
        print(int(dt.timestamp()))
        break
    except ValueError:
        pass
PY
)"
    fi

    if [ -z "$end_epoch" ]; then
        local normalized
        normalized="$(printf '%s' "$end_str" | tr -s ' ')"
        end_epoch="$(date -j -u -f "%b %d %H:%M:%S %Y %Z" "$normalized" +%s 2>/dev/null || true)"
    fi

    if [ -n "$end_epoch" ]; then
        echo $(( (end_epoch - now_epoch) / 86400 ))
    else
        echo "?"
    fi
}

# 检查证书是否在指定天数内到期（返回 0 表示需要续期，返回 1 表示仍然有效）
cert_needs_renewal() {
    local cert_file="$1"
    local renew_days="$2"
    [ -f "$cert_file" ] || return 0
    local secs=$(( renew_days * 86400 ))
    if openssl x509 -in "$cert_file" -noout -checkend "$secs" >/dev/null 2>&1; then
        return 1
    else
        return 0
    fi
}

# ---------- 本地私有根 CA ----------

ca_init_internal() {
    local out_dir="$1"
    local cn="$2"
    local days="$3"
    local key_type="$4"
    local force="${5:-0}"

    require_cmd openssl

    local ca_dir="$out_dir/ca"
    local ca_key="$ca_dir/rootCA.key"
    local ca_crt="$ca_dir/rootCA.crt"

    if [ -f "$ca_key" ] && [ -f "$ca_crt" ] && [ "$force" != "1" ]; then
        log_info "本地私有根 CA 已存在: $ca_crt"
        return 0
    fi

    local tmp_dir
    tmp_dir="$(mktemp -d)"
    local cfg="$tmp_dir/ca.cnf"
    local key_tmp="$tmp_dir/rootCA.key"
    local crt_tmp="$tmp_dir/rootCA.crt"

    cat > "$cfg" <<EOF
[req]
prompt             = no
default_md         = sha256
distinguished_name = dn
x509_extensions    = v3_ca

[dn]
CN = $cn

[v3_ca]
subjectKeyIdentifier   = hash
authorityKeyIdentifier = keyid:always,issuer
basicConstraints       = critical, CA:TRUE
keyUsage               = critical, digitalSignature, cRLSign, keyCertSign
EOF

    log_info "正在生成本地私有根 CA（CN=${cn}，有效期 ${days} 天，密钥 ${key_type}）..."
    generate_private_key "$key_type" "$key_tmp"

    openssl req -new -x509 \
        -key "$key_tmp" \
        -out "$crt_tmp" \
        -days "$days" \
        -config "$cfg" \
        -extensions v3_ca

    openssl x509 -in "$crt_tmp" -noout >/dev/null 2>&1 || { rm -rf "$tmp_dir"; die "根 CA 证书校验失败"; }

    mkdir -p "$ca_dir"
    chmod 755 "$ca_dir"
    (
        umask 077
        mv "$key_tmp" "$ca_key"
        chmod 600 "$ca_key"
    )
    mv "$crt_tmp" "$ca_crt"
    chmod 644 "$ca_crt"
    rm -rf "$tmp_dir"

    log_ok "本地私有根 CA 创建成功！"
    log_info "  根证书 : $ca_crt"
    log_info "  根私钥 : ${ca_key}（权限 600，请妥善保管）"
    log_info "  到期日 : $(get_cert_enddate "$ca_crt")"
    log_info "  提示   : 将 $ca_crt 导入客户端/浏览器信任库后，后续签发的所有自签证书均自动受信任。"
}

ensure_ca_ready() {
    local out_dir="$1"
    local ca_dir="$out_dir/ca"
    if [ ! -f "$ca_dir/rootCA.key" ] || [ ! -f "$ca_dir/rootCA.crt" ]; then
        log_info "尚未初始化本地私有根 CA，自动创建默认根 CA..."
        ca_init_internal "$out_dir" "$DEFAULT_CA_CN" "$DEFAULT_CA_DAYS" "$DEFAULT_CA_KEY_TYPE" "0"
    fi
}

# ---------- 由本地私有根 CA 签发自签服务器证书 ----------

issue_selfsigned_internal() {
    local primary="$1"
    local domains_csv="$2"
    local key_type="$3"
    local days="$4"
    local out_dir="$5"
    local target_dir="$6"

    require_cmd openssl
    ensure_ca_ready "$out_dir"

    local ca_dir="$out_dir/ca"
    local ca_key="$ca_dir/rootCA.key"
    local ca_crt="$ca_dir/rootCA.crt"
    local ca_srl="$ca_dir/rootCA.srl"

    local tmp_dir
    tmp_dir="$(mktemp -d)"

    local req_cfg="$tmp_dir/req.cnf"
    local ext_cfg="$tmp_dir/ext.cnf"
    local key_tmp="$tmp_dir/privkey.pem"
    local csr_tmp="$tmp_dir/server.csr"
    local cert_tmp="$tmp_dir/cert.pem"
    local fullchain_tmp="$tmp_dir/fullchain.pem"

    cat > "$req_cfg" <<EOF
[req]
prompt             = no
default_md         = sha256
distinguished_name = dn

[dn]
CN = $primary
EOF

    cat > "$ext_cfg" <<EOF
[v3_req]
basicConstraints       = critical, CA:FALSE
keyUsage               = critical, digitalSignature, keyEncipherment
extendedKeyUsage       = serverAuth, clientAuth
subjectKeyIdentifier   = hash
authorityKeyIdentifier = keyid,issuer
subjectAltName         = @alt_names

[alt_names]
EOF

    local dns_idx=1
    local ip_idx=1
    local old_ifs="$IFS"
    IFS=','
    local d
    for d in $domains_csv; do
        [ -n "$d" ] || continue
        if is_ip_address "$d"; then
            printf 'IP.%d = %s\n' "$ip_idx" "$d" >> "$ext_cfg"
            ip_idx=$((ip_idx + 1))
        else
            printf 'DNS.%d = %s\n' "$dns_idx" "$d" >> "$ext_cfg"
            dns_idx=$((dns_idx + 1))
        fi
    done
    IFS="$old_ifs"

    generate_private_key "$key_type" "$key_tmp"

    openssl req -new \
        -key "$key_tmp" \
        -out "$csr_tmp" \
        -config "$req_cfg"

    openssl x509 -req \
        -in "$csr_tmp" \
        -CA "$ca_crt" \
        -CAkey "$ca_key" \
        -CAserial "$ca_srl" \
        -CAcreateserial \
        -out "$cert_tmp" \
        -days "$days" \
        -sha256 \
        -extfile "$ext_cfg" \
        -extensions v3_req 2>/dev/null

    # 校验生成的证书及证书链有效
    if ! openssl x509 -in "$cert_tmp" -noout >/dev/null 2>&1; then
        rm -rf "$tmp_dir"
        die "生成的自签证书校验失败"
    fi
    if ! openssl verify -CAfile "$ca_crt" "$cert_tmp" >/dev/null 2>&1; then
        rm -rf "$tmp_dir"
        die "自签证书链验证失败（无法通过本地根 CA 验证）"
    fi

    cat "$cert_tmp" "$ca_crt" > "$fullchain_tmp"

    mkdir -p "$target_dir"
    chmod 755 "$target_dir"
    (
        umask 077
        mv "$key_tmp" "$target_dir/privkey.pem"
        chmod 600 "$target_dir/privkey.pem"
    )
    mv "$cert_tmp" "$target_dir/cert.pem"
    mv "$fullchain_tmp" "$target_dir/fullchain.pem"
    chmod 644 "$target_dir/cert.pem" "$target_dir/fullchain.pem"

    rm -rf "$tmp_dir"
}

# ---------- acme.sh 管理（90 天证书，Standalone 模式） ----------

find_acme_sh() {
    if [ -x "$ACME_HOME/acme.sh" ]; then
        printf '%s' "$ACME_HOME/acme.sh"
        return 0
    fi
    if command -v acme.sh >/dev/null 2>&1; then
        command -v acme.sh
        return 0
    fi
    return 1
}

install_acme_sh() {
    local email="${1:-}"
    require_cmd curl
    log_info "未检测到 acme.sh，正在从官方源安装到 $ACME_HOME ..."
    if [ -n "$email" ]; then
        curl -fsSL https://get.acme.sh | sh -s -- --nocron --home "$ACME_HOME" email="$email"
    else
        curl -fsSL https://get.acme.sh | sh -s -- --nocron --home "$ACME_HOME"
    fi
    [ -x "$ACME_HOME/acme.sh" ] || die "acme.sh 安装失败，请检查网络连接"
    log_ok "acme.sh 安装完成（已启用 --nocron，由 certctl.sh 统一负责定时续期）"
}

ensure_acme_sh() {
    local email="${1:-}"
    local bin
    if bin="$(find_acme_sh)"; then
        printf '%s' "$bin"
        return 0
    fi
    install_acme_sh "$email" >&2
    printf '%s' "$ACME_HOME/acme.sh"
}

check_standalone_prereqs() {
    local port="$1"
    if ! command -v socat >/dev/null 2>&1; then
        die "Standalone 模式需要 socat，请先安装（Debian/Ubuntu: apt install -y socat；RHEL/CentOS: yum install -y socat）"
    fi

    local in_use=0
    if command -v ss >/dev/null 2>&1; then
        if ss -tln 2>/dev/null | awk -v p=":$port" 'NR>1 && $4 ~ (p "$") {found=1} END{exit !found}'; then
            in_use=1
        fi
    elif command -v netstat >/dev/null 2>&1; then
        if netstat -tln 2>/dev/null | awk -v p=":$port" 'NR>2 && $4 ~ (p "$") {found=1} END{exit !found}'; then
            in_use=1
        fi
    elif command -v lsof >/dev/null 2>&1; then
        if lsof -nP -iTCP:"$port" -sTCP:LISTEN >/dev/null 2>&1; then
            in_use=1
        fi
    fi

    if [ "$in_use" -eq 1 ]; then
        die "端口 ${port} 已被占用，Standalone 模式需要临时监听该端口。请先检查并释放端口（例如: ss -tlnp 'sport = :${port}'）。"
    fi
}

acme_keylength_arg() {
    case "$1" in
        ec256|ecdsa) echo "ec-256" ;;
        ec384)       echo "ec-384" ;;
        rsa2048)     echo "2048" ;;
        rsa4096)     echo "4096" ;;
        *)           die "不支持的密钥类型: ${1}（可选: ec256, ec384, rsa2048, rsa4096）" ;;
    esac
}

acme_is_ecc() {
    case "$1" in
        ec256|ec384|ecdsa) return 0 ;;
        *) return 1 ;;
    esac
}

issue_acme_internal() {
    local primary="$1"
    local domains_csv="$2"
    local key_type="$3"
    local ca="$4"
    local email="$5"
    local http_port="$6"
    local staging="$7"
    local target_dir="$8"
    local mode="${9:-issue}" # issue 或 renew

    require_cmd openssl
    check_standalone_prereqs "$http_port"

    local acme_bin
    acme_bin="$(ensure_acme_sh "$email")"

    local server_arg
    case "$ca" in
        letsencrypt|le)
            if [ "$staging" = "1" ]; then
                server_arg="letsencrypt_test"
            else
                server_arg="letsencrypt"
            fi
            ;;
        zerossl)
            server_arg="zerossl"
            ;;
        *)
            die "不支持的 CA: ${ca}（可选: letsencrypt, zerossl）"
            ;;
    esac

    local keylen
    keylen="$(acme_keylength_arg "$key_type")"

    if [ "$mode" = "issue" ]; then
        local args=()
        args+=(--issue --standalone --server "$server_arg" --keylength "$keylen")
        if [ "$http_port" != "80" ]; then
            args+=(--httpport "$http_port")
        fi

        local old_ifs="$IFS"
        IFS=','
        local d
        for d in $domains_csv; do
            [ -n "$d" ] || continue
            args+=(-d "$d")
        done
        IFS="$old_ifs"

        if [ "$ca" = "zerossl" ]; then
            [ -n "$email" ] || die "使用 ZeroSSL 时必须通过 --email 指定邮箱"
            "$acme_bin" --register-account -m "$email" --server zerossl >/dev/null 2>&1 || true
        fi

        log_info "正在通过 Standalone（端口 ${http_port}）向 ${server_arg} 申请 90 天证书..."
        "$acme_bin" "${args[@]}"
    else
        local renew_args=(--renew -d "$primary" --server "$server_arg" --force)
        if acme_is_ecc "$key_type"; then
            renew_args+=(--ecc)
        fi
        log_info "正在通过 acme.sh 续期 90 天证书: $primary ..."
        "$acme_bin" "${renew_args[@]}"
    fi

    # 导出到临时目录校验通过后再原子替换
    local tmp_dir
    tmp_dir="$(mktemp -d)"
    local install_args=(
        --install-cert -d "$primary"
        --key-file "$tmp_dir/privkey.pem"
        --cert-file "$tmp_dir/cert.pem"
        --fullchain-file "$tmp_dir/fullchain.pem"
    )
    if acme_is_ecc "$key_type"; then
        install_args+=(--ecc)
    fi

    (
        umask 077
        "$acme_bin" "${install_args[@]}"
    )

    if ! openssl x509 -in "$tmp_dir/cert.pem" -noout >/dev/null 2>&1; then
        rm -rf "$tmp_dir"
        die "导出的 90 天证书校验失败"
    fi

    mkdir -p "$target_dir"
    chmod 755 "$target_dir"
    (
        umask 077
        mv "$tmp_dir/privkey.pem" "$target_dir/privkey.pem"
        chmod 600 "$target_dir/privkey.pem"
    )
    mv "$tmp_dir/cert.pem" "$target_dir/cert.pem"
    mv "$tmp_dir/fullchain.pem" "$target_dir/fullchain.pem"
    chmod 644 "$target_dir/cert.pem" "$target_dir/fullchain.pem"
    rm -rf "$tmp_dir"
}

# ---------- 子命令实现 ----------

cmd_ca() {
    local action="${1:-info}"
    shift || true

    local cn="$DEFAULT_CA_CN"
    local days="$DEFAULT_CA_DAYS"
    local key_type="$DEFAULT_CA_KEY_TYPE"
    local force="0"
    local out_dir="$DEFAULT_CERT_DIR"

    while [ $# -gt 0 ]; do
        case "$1" in
            --cn)
                [ $# -ge 2 ] || die "$1 需要参数"
                cn="$2"; shift 2 ;;
            --days)
                [ $# -ge 2 ] || die "$1 需要参数"
                days="$2"; shift 2 ;;
            --key-type)
                [ $# -ge 2 ] || die "$1 需要参数"
                key_type="$2"; shift 2 ;;
            --force|-f)
                force="1"; shift ;;
            --out-dir)
                [ $# -ge 2 ] || die "$1 需要参数"
                out_dir="$2"; shift 2 ;;
            -h|--help)
                show_usage; exit 0 ;;
            *)
                die "未知参数: ${1}（运行 $0 help 查看用法）" ;;
        esac
    done

    case "$action" in
        init)
            is_uint "$days" || die "--days 必须为正整数"
            ca_init_internal "$out_dir" "$cn" "$days" "$key_type" "$force"
            ;;
        info|status)
            local ca_crt="$out_dir/ca/rootCA.crt"
            local ca_key="$out_dir/ca/rootCA.key"
            if [ ! -f "$ca_crt" ]; then
                log_warn "尚未初始化本地私有根 CA。可执行：$0 ca init"
                return 0
            fi
            log_ok "本地私有根 CA 信息："
            printf "  根证书   : %s\n" "$ca_crt"
            printf "  根私钥   : %s\n" "$ca_key"
            printf "  主题     : %s\n" "$(get_cert_subject "$ca_crt")"
            printf "  到期时间 : %s（剩余 %s 天）\n" "$(get_cert_enddate "$ca_crt")" "$(get_cert_days_left "$ca_crt")"
            printf "  SHA256   : %s\n" "$(get_cert_fingerprint "$ca_crt")"
            printf "\n导入 Linux 系统信任库示例：\n"
            printf "  Debian/Ubuntu : sudo cp %s /usr/local/share/ca-certificates/certctl-root-ca.crt && sudo update-ca-certificates\n" "$ca_crt"
            printf "  RHEL/CentOS   : sudo cp %s /etc/pki/ca-trust/source/anchors/certctl-root-ca.crt && sudo update-ca-trust\n" "$ca_crt"
            ;;
        *)
            die "未知 ca 操作: ${action}（可选: init, info）"
            ;;
    esac
}

cmd_selfsigned() {
    local domains=()
    local days="$DEFAULT_SELFSIGNED_DAYS"
    local key_type="$DEFAULT_KEY_TYPE"
    local renew_days="$DEFAULT_RENEW_DAYS"
    local out_dir="$DEFAULT_CERT_DIR"

    while [ $# -gt 0 ]; do
        case "$1" in
            -d|--domain)
                [ $# -ge 2 ] || die "$1 需要参数"
                domains+=("$2"); shift 2 ;;
            --days)
                [ $# -ge 2 ] || die "$1 需要参数"
                days="$2"; shift 2 ;;
            --key-type)
                [ $# -ge 2 ] || die "$1 需要参数"
                key_type="$2"; shift 2 ;;
            --renew-days)
                [ $# -ge 2 ] || die "$1 需要参数"
                renew_days="$2"; shift 2 ;;
            --out-dir)
                [ $# -ge 2 ] || die "$1 需要参数"
                out_dir="$2"; shift 2 ;;
            -h|--help)
                show_usage; exit 0 ;;
            *)
                die "未知参数: ${1}（运行 $0 help 查看用法）" ;;
        esac
    done

    [ ${#domains[@]} -gt 0 ] || die "请至少指定一个域名或 IP，例如: -d example.local"
    is_uint "$days" || die "--days 必须为正整数"
    is_uint "$renew_days" || die "--renew-days 必须为正整数"

    local primary="${domains[0]}"
    local domains_csv
    domains_csv="$(IFS=','; echo "${domains[*]}")"
    local dir_name
    dir_name="$(sanitize_dir_name "$primary")"
    local target_dir="$out_dir/$dir_name"

    log_info "正在使用本地私有根 CA 签发自签证书: ${domains_csv}（有效期 ${days} 天，密钥 ${key_type}）..."
    issue_selfsigned_internal "$primary" "$domains_csv" "$key_type" "$days" "$out_dir" "$target_dir"

    META_TYPE="selfsigned"
    META_PRIMARY_DOMAIN="$primary"
    META_DOMAINS="$domains_csv"
    META_KEY_TYPE="$key_type"
    META_DAYS="$days"
    META_CA="local-ca"
    META_EMAIL=""
    META_HTTP_PORT=""
    META_STAGING=""
    META_RENEW_DAYS="$renew_days"
    META_CREATED_AT=""
    if [ -f "$target_dir/meta.conf" ]; then
        META_CREATED_AT="$(grep '^CREATED_AT=' "$target_dir/meta.conf" | head -n1 | cut -d= -f2- || true)"
    fi
    write_meta "$target_dir/meta.conf"

    log_ok "自签证书签发成功（已通过本地私有根 CA 验证）！"
    log_info "  证书链 : $target_dir/fullchain.pem"
    log_info "  证书   : $target_dir/cert.pem"
    log_info "  私钥   : $target_dir/privkey.pem"
    log_info "  根 CA  : $out_dir/ca/rootCA.crt"
    log_info "  到期日 : $(get_cert_enddate "$target_dir/cert.pem")"
}

cmd_acme() {
    local domains=()
    local ca="letsencrypt"
    local email=""
    local key_type="$DEFAULT_KEY_TYPE"
    local renew_days="$DEFAULT_RENEW_DAYS"
    local http_port="$DEFAULT_HTTP_PORT"
    local staging="0"
    local out_dir="$DEFAULT_CERT_DIR"

    while [ $# -gt 0 ]; do
        case "$1" in
            -d|--domain)
                [ $# -ge 2 ] || die "$1 需要参数"
                domains+=("$2"); shift 2 ;;
            --ca)
                [ $# -ge 2 ] || die "$1 需要参数"
                ca="$2"; shift 2 ;;
            --email|-m)
                [ $# -ge 2 ] || die "$1 需要参数"
                email="$2"; shift 2 ;;
            --key-type)
                [ $# -ge 2 ] || die "$1 需要参数"
                key_type="$2"; shift 2 ;;
            --renew-days)
                [ $# -ge 2 ] || die "$1 需要参数"
                renew_days="$2"; shift 2 ;;
            --http-port)
                [ $# -ge 2 ] || die "$1 需要参数"
                http_port="$2"; shift 2 ;;
            --staging)
                staging="1"; shift ;;
            --out-dir)
                [ $# -ge 2 ] || die "$1 需要参数"
                out_dir="$2"; shift 2 ;;
            -h|--help)
                show_usage; exit 0 ;;
            *)
                die "未知参数: ${1}（运行 $0 help 查看用法）" ;;
        esac
    done

    [ ${#domains[@]} -gt 0 ] || die "请至少指定一个域名，例如: -d example.com"
    is_uint "$renew_days" || die "--renew-days 必须为正整数"
    is_uint "$http_port" || die "--http-port 必须为有效端口号"

    local primary="${domains[0]}"
    local domains_csv
    domains_csv="$(IFS=','; echo "${domains[*]}")"
    local dir_name
    dir_name="$(sanitize_dir_name "$primary")"
    local target_dir="$out_dir/$dir_name"

    issue_acme_internal "$primary" "$domains_csv" "$key_type" "$ca" "$email" "$http_port" "$staging" "$target_dir" "issue"

    META_TYPE="acme"
    META_PRIMARY_DOMAIN="$primary"
    META_DOMAINS="$domains_csv"
    META_KEY_TYPE="$key_type"
    META_DAYS="90"
    META_CA="$ca"
    META_EMAIL="$email"
    META_HTTP_PORT="$http_port"
    META_STAGING="$staging"
    META_RENEW_DAYS="$renew_days"
    META_CREATED_AT=""
    if [ -f "$target_dir/meta.conf" ]; then
        META_CREATED_AT="$(grep '^CREATED_AT=' "$target_dir/meta.conf" | head -n1 | cut -d= -f2- || true)"
    fi
    write_meta "$target_dir/meta.conf"

    log_ok "90 天证书申请成功！"
    log_info "  证书链 : $target_dir/fullchain.pem"
    log_info "  证书   : $target_dir/cert.pem"
    log_info "  私钥   : $target_dir/privkey.pem"
    log_info "  到期日 : $(get_cert_enddate "$target_dir/cert.pem")"
}

cmd_renew() {
    local override_renew_days=""
    local force="0"
    local only_domain=""
    local out_dir="$DEFAULT_CERT_DIR"

    while [ $# -gt 0 ]; do
        case "$1" in
            --renew-days)
                [ $# -ge 2 ] || die "$1 需要参数"
                override_renew_days="$2"; shift 2 ;;
            --force|-f)
                force="1"; shift ;;
            -d|--domain)
                [ $# -ge 2 ] || die "$1 需要参数"
                only_domain="$2"; shift 2 ;;
            --out-dir)
                [ $# -ge 2 ] || die "$1 需要参数"
                out_dir="$2"; shift 2 ;;
            -h|--help)
                show_usage; exit 0 ;;
            *)
                die "未知参数: ${1}（运行 $0 help 查看用法）" ;;
        esac
    done

    if [ -n "$override_renew_days" ]; then
        is_uint "$override_renew_days" || die "--renew-days 必须为正整数"
    fi

    if [ ! -d "$out_dir" ]; then
        log_info "证书目录不存在（${out_dir}），暂无需要续期的证书。"
        return 0
    fi

    # 并发锁：Linux 优先使用 flock，无 flock 时回退原子目录锁
    local lock_file="$out_dir/.renew.lock"
    local lock_dir="$out_dir/.renew.lock.d"
    local used_flock=0
    if command -v flock >/dev/null 2>&1; then
        exec 9>"$lock_file"
        if ! flock -n 9; then
            log_warn "检测到另一个续期进程正在运行（${lock_file}），本次跳过。"
            return 0
        fi
        used_flock=1
    else
        if ! mkdir "$lock_dir" 2>/dev/null; then
            log_warn "检测到另一个续期进程正在运行（${lock_dir}），本次跳过。"
            return 0
        fi
        trap 'rmdir "$lock_dir" 2>/dev/null || true' EXIT
    fi

    local total=0 renewed=0 skipped=0 failed=0
    local meta_file cert_dir cert_file threshold days_left

    for meta_file in "$out_dir"/*/meta.conf; do
        [ -f "$meta_file" ] || continue
        cert_dir="$(dirname "$meta_file")"
        load_meta "$meta_file"

        if [ -n "$only_domain" ] && [ "$META_PRIMARY_DOMAIN" != "$only_domain" ]; then
            continue
        fi

        total=$((total + 1))
        cert_file="$cert_dir/cert.pem"
        threshold="${override_renew_days:-${META_RENEW_DAYS:-$DEFAULT_RENEW_DAYS}}"
        days_left="$(get_cert_days_left "$cert_file")"

        if [ "$force" != "1" ] && ! cert_needs_renewal "$cert_file" "$threshold"; then
            log_info "跳过 [${META_PRIMARY_DOMAIN}]（类型: ${META_TYPE}，剩余 ${days_left} 天 > 阈值 ${threshold} 天）"
            skipped=$((skipped + 1))
            continue
        fi

        log_info "开始续期 [${META_PRIMARY_DOMAIN}]（类型: ${META_TYPE}，剩余 ${days_left} 天，阈值 ${threshold} 天，强制: ${force}）..."

        local rc=0
        case "$META_TYPE" in
            selfsigned)
                issue_selfsigned_internal \
                    "$META_PRIMARY_DOMAIN" \
                    "$META_DOMAINS" \
                    "${META_KEY_TYPE:-$DEFAULT_KEY_TYPE}" \
                    "${META_DAYS:-$DEFAULT_SELFSIGNED_DAYS}" \
                    "$out_dir" \
                    "$cert_dir" || rc=$?
                ;;
            acme)
                issue_acme_internal \
                    "$META_PRIMARY_DOMAIN" \
                    "$META_DOMAINS" \
                    "${META_KEY_TYPE:-$DEFAULT_KEY_TYPE}" \
                    "${META_CA:-letsencrypt}" \
                    "$META_EMAIL" \
                    "${META_HTTP_PORT:-$DEFAULT_HTTP_PORT}" \
                    "${META_STAGING:-0}" \
                    "$cert_dir" \
                    "renew" || rc=$?
                ;;
            *)
                log_error "未知的证书类型: ${META_TYPE}（${meta_file}）"
                rc=1
                ;;
        esac

        if [ "$rc" -eq 0 ]; then
            write_meta "$meta_file"
            log_ok "续期成功 [$META_PRIMARY_DOMAIN]，新到期日: $(get_cert_enddate "$cert_file")"
            renewed=$((renewed + 1))
        else
            log_error "续期失败 [${META_PRIMARY_DOMAIN}]（退出码: ${rc}）"
            failed=$((failed + 1))
        fi
    done

    if [ "$used_flock" -eq 1 ]; then
        exec 9>&-
    else
        rmdir "$lock_dir" 2>/dev/null || true
        trap - EXIT
    fi

    log_info "续期检查汇总：共 ${total} 个，已续期 ${renewed} 个，跳过 ${skipped} 个，失败 ${failed} 个。"
    [ "$failed" -eq 0 ] || return 1
}

cmd_list() {
    local out_dir="$DEFAULT_CERT_DIR"
    while [ $# -gt 0 ]; do
        case "$1" in
            --out-dir)
                [ $# -ge 2 ] || die "$1 需要参数"
                out_dir="$2"; shift 2 ;;
            -h|--help)
                show_usage; exit 0 ;;
            *)
                die "未知参数: $1" ;;
        esac
    done

    if [ ! -d "$out_dir" ]; then
        log_info "暂无受管证书（目录不存在: ${out_dir}）。"
        return 0
    fi

    printf "%b%-28s %-11s %-10s %-26s %-10s %s%b\n" \
        "$C_BOLD" "DOMAIN" "TYPE" "DAYS_LEFT" "EXPIRES_AT" "STATUS" "RENEW_BEFORE" "$C_RESET"
    printf "%-28s %-11s %-10s %-26s %-10s %s\n" \
        "----------------------------" "-----------" "----------" "--------------------------" "----------" "------------"

    local count=0 meta_file cert_dir cert_file days_left end_date threshold status status_color
    for meta_file in "$out_dir"/*/meta.conf; do
        [ -f "$meta_file" ] || continue
        count=$((count + 1))
        cert_dir="$(dirname "$meta_file")"
        load_meta "$meta_file"
        cert_file="$cert_dir/cert.pem"
        threshold="${META_RENEW_DAYS:-$DEFAULT_RENEW_DAYS}"

        if [ -f "$cert_file" ]; then
            days_left="$(get_cert_days_left "$cert_file")"
            end_date="$(get_cert_enddate "$cert_file")"
            if ! openssl x509 -in "$cert_file" -noout -checkend 0 >/dev/null 2>&1; then
                status="EXPIRED"
                status_color="$C_RED"
            elif cert_needs_renewal "$cert_file" "$threshold"; then
                status="EXPIRING"
                status_color="$C_YELLOW"
            else
                status="VALID"
                status_color="$C_GREEN"
            fi
        else
            days_left="-"
            end_date="MISSING"
            status="MISSING"
            status_color="$C_RED"
        fi

        printf "%-28s %-11s %-10s %-26s %b%-10s%b %s天\n" \
            "$META_PRIMARY_DOMAIN" "$META_TYPE" "$days_left" "$end_date" \
            "$status_color" "$status" "$C_RESET" "$threshold"
    done

    if [ "$count" -eq 0 ]; then
        log_info "证书目录 $out_dir 中还没有管理的证书。"
    fi
}

cmd_cron() {
    local action="${1:-status}"
    shift || true

    local schedule="30 3 * * *"
    local renew_days=""
    local out_dir="$DEFAULT_CERT_DIR"
    local log_file=""

    while [ $# -gt 0 ]; do
        case "$1" in
            --schedule)
                [ $# -ge 2 ] || die "$1 需要参数"
                schedule="$2"; shift 2 ;;
            --renew-days)
                [ $# -ge 2 ] || die "$1 需要参数"
                renew_days="$2"; shift 2 ;;
            --out-dir)
                [ $# -ge 2 ] || die "$1 需要参数"
                out_dir="$2"; shift 2 ;;
            --log-file)
                [ $# -ge 2 ] || die "$1 需要参数"
                log_file="$2"; shift 2 ;;
            -h|--help)
                show_usage; exit 0 ;;
            *)
                die "未知参数: ${1}（运行 $0 help 查看用法）" ;;
        esac
    done

    if [ -n "$renew_days" ]; then
        is_uint "$renew_days" || die "--renew-days 必须为正整数"
    fi

    require_cmd crontab
    [ -n "$log_file" ] || log_file="$out_dir/renew.log"
    local marker="# certctl-auto-renew"

    case "$action" in
        install)
            mkdir -p "$(dirname "$log_file")"
            local cmd="\"$SCRIPT_PATH\" renew --out-dir \"$out_dir\""
            [ -n "$renew_days" ] && cmd="$cmd --renew-days $renew_days"
            local cron_line="$schedule $cmd >> \"$log_file\" 2>&1 $marker"

            local existing
            existing="$(crontab -l 2>/dev/null || true)"
            {
                printf '%s\n' "$existing" | grep -v "$marker" | sed '/^[[:space:]]*$/d' || true
                printf '%s\n' "$cron_line"
            } | crontab -

            log_ok "已安装自动续期定时任务："
            log_info "  $cron_line"
            ;;
        remove|uninstall)
            local existing
            existing="$(crontab -l 2>/dev/null || true)"
            if printf '%s\n' "$existing" | grep -q "$marker"; then
                printf '%s\n' "$existing" | grep -v "$marker" | crontab -
                log_ok "已移除自动续期定时任务。"
            else
                log_info "当前 crontab 中没有 certctl 自动续期任务。"
            fi
            ;;
        status)
            local existing
            existing="$(crontab -l 2>/dev/null || true)"
            if printf '%s\n' "$existing" | grep -q "$marker"; then
                log_ok "已配置自动续期定时任务："
                printf '%s\n' "$existing" | grep "$marker"
            else
                log_warn "尚未配置自动续期定时任务。可执行：$0 cron install"
            fi
            ;;
        *)
            die "未知 cron 操作: ${action}（可选: install, remove, status）"
            ;;
    esac
}

cmd_install_acme() {
    local email=""
    while [ $# -gt 0 ]; do
        case "$1" in
            --email|-m)
                [ $# -ge 2 ] || die "$1 需要参数"
                email="$2"; shift 2 ;;
            *)
                die "未知参数: $1" ;;
        esac
    done
    install_acme_sh "$email"
}

cmd_delete() {
    local domain=""
    local yes="0"
    local out_dir="$DEFAULT_CERT_DIR"

    while [ $# -gt 0 ]; do
        case "$1" in
            -d|--domain)
                [ $# -ge 2 ] || die "$1 需要参数"
                domain="$2"; shift 2 ;;
            -y|--yes)
                yes="1"; shift ;;
            --out-dir)
                [ $# -ge 2 ] || die "$1 需要参数"
                out_dir="$2"; shift 2 ;;
            -h|--help)
                show_usage; exit 0 ;;
            *)
                die "未知参数: ${1}（运行 $0 help 查看用法）" ;;
        esac
    done

    [ -n "$domain" ] || die "请指定要删除的主域名，例如: -d example.com"
    local dir_name
    dir_name="$(sanitize_dir_name "$domain")"
    [ "$dir_name" != "ca" ] || die "不能使用 delete 删除根 CA 目录"

    local target_dir="$out_dir/$dir_name"
    [ -f "$target_dir/meta.conf" ] || die "未找到受管证书: ${domain}（目录: ${target_dir}）"

    if [ "$yes" != "1" ]; then
        local ans=""
        printf "确认删除受管证书 [%s]（目录: %s）？[y/N]: " "$domain" "$target_dir"
        read -r ans || return 1
        case "$ans" in
            y|Y|yes|YES) ;;
            *) log_info "已取消删除。"; return 0 ;;
        esac
    fi

    rm -rf "$target_dir"
    log_ok "已删除受管证书: ${domain}"
}

# ---------- 终端交互式菜单（TUI） ----------

menu_pause() {
    printf "\n%b按回车键返回主菜单...%b" "$C_DIM" "$C_RESET"
    local _dummy=""
    read -r _dummy || true
}

menu_prompt() {
    local label="$1"
    local default_val="${2:-}"
    local input=""
    if [ -n "$default_val" ]; then
        printf "%b%s%b [%s]: " "$C_CYAN" "$label" "$C_RESET" "$default_val" >&2
    else
        printf "%b%s%b: " "$C_CYAN" "$label" "$C_RESET" >&2
    fi
    if ! read -r input; then
        return 1
    fi
    # 去除首尾空白
    input="$(printf '%s' "$input" | sed 's/^[[:space:]]*//; s/[[:space:]]*$//')"
    if [ -z "$input" ]; then
        printf '%s' "$default_val"
    else
        printf '%s' "$input"
    fi
}

menu_render_dashboard() {
    local out_dir="$1"
    [ -t 1 ] && clear || true

    # 统计根 CA 状态
    local ca_status
    if [ -f "$out_dir/ca/rootCA.crt" ] && [ -f "$out_dir/ca/rootCA.key" ]; then
        local ca_days
        ca_days="$(get_cert_days_left "$out_dir/ca/rootCA.crt")"
        ca_status="${C_GREEN}已初始化${C_RESET}（剩余 ${ca_days} 天）"
    else
        ca_status="${C_YELLOW}未初始化${C_RESET}（签发自签证书时自动创建）"
    fi

    # 统计证书数量与状态
    local total=0 valid=0 expiring=0 expired=0
    local meta_file cert_dir cert_file threshold
    if [ -d "$out_dir" ]; then
        for meta_file in "$out_dir"/*/meta.conf; do
            [ -f "$meta_file" ] || continue
            total=$((total + 1))
            cert_dir="$(dirname "$meta_file")"
            load_meta "$meta_file"
            cert_file="$cert_dir/cert.pem"
            threshold="${META_RENEW_DAYS:-$DEFAULT_RENEW_DAYS}"
            if [ ! -f "$cert_file" ] || ! openssl x509 -in "$cert_file" -noout -checkend 0 >/dev/null 2>&1; then
                expired=$((expired + 1))
            elif cert_needs_renewal "$cert_file" "$threshold"; then
                expiring=$((expiring + 1))
            else
                valid=$((valid + 1))
            fi
        done
    fi

    local cert_summary="共 ${total} 张"
    if [ "$total" -gt 0 ]; then
        cert_summary="${cert_summary}（${C_GREEN}正常 ${valid}${C_RESET} / ${C_YELLOW}临期 ${expiring}${C_RESET} / ${C_RED}过期 ${expired}${C_RESET}）"
    fi

    # 统计 crontab 状态
    local cron_status="${C_YELLOW}未开启${C_RESET}"
    if command -v crontab >/dev/null 2>&1; then
        local cron_line
        cron_line="$(crontab -l 2>/dev/null | grep '# certctl-auto-renew' | head -n1 || true)"
        if [ -n "$cron_line" ]; then
            local sched
            sched="$(printf '%s' "$cron_line" | awk '{print $1" "$2" "$3" "$4" "$5}')"
            cron_status="${C_GREEN}已开启${C_RESET}（${sched}）"
        fi
    fi

    printf "%b╔══════════════════════════════════════════════════════════════╗%b\n" "$C_CYAN" "$C_RESET"
    printf "%b║%b                %bcertctl 证书管理控制台%b                        %b║%b\n" "$C_CYAN" "$C_RESET" "$C_BOLD" "$C_RESET" "$C_CYAN" "$C_RESET"
    printf "%b╚══════════════════════════════════════════════════════════════╝%b\n" "$C_CYAN" "$C_RESET"
    printf "  %b证书目录%b : %s\n" "$C_BOLD" "$C_RESET" "$out_dir"
    printf "  %b本地根CA%b : %b\n" "$C_BOLD" "$C_RESET" "$ca_status"
    printf "  %b受管证书%b : %b\n" "$C_BOLD" "$C_RESET" "$cert_summary"
    printf "  %b自动续期%b : %b\n" "$C_BOLD" "$C_RESET" "$cron_status"
    printf "%b────────────────────────────────────────────────────────────────%b\n" "$C_DIM" "$C_RESET"
    printf "  %b[1]%b 申请自签证书（本地私有根 CA，支持域名 / 通配符 / IP）\n" "$C_GREEN" "$C_RESET"
    printf "  %b[2]%b 申请 90 天证书（Let's Encrypt / ZeroSSL，Standalone 80 端口）\n" "$C_GREEN" "$C_RESET"
    printf "  %b[3]%b 查看所有受管证书列表与状态\n" "$C_BLUE" "$C_RESET"
    printf "  %b[4]%b 立即检查并续期即将到期的证书\n" "$C_BLUE" "$C_RESET"
    printf "  %b[5]%b 本地私有根 CA 管理（查看信息 / 初始化）\n" "$C_BLUE" "$C_RESET"
    printf "  %b[6]%b 定时自动续期管理（开启 / 查看 / 关闭 crontab）\n" "$C_BLUE" "$C_RESET"
    printf "  %b[7]%b 查看续期日志（renew.log）\n" "$C_BLUE" "$C_RESET"
    printf "  %b[8]%b 删除指定受管证书\n" "$C_YELLOW" "$C_RESET"
    printf "  %b[0]%b 退出\n" "$C_DIM" "$C_RESET"
    printf "%b────────────────────────────────────────────────────────────────%b\n" "$C_DIM" "$C_RESET"
}

menu_selfsigned() {
    local out_dir="$1"
    printf "\n%b== 申请自签证书（本地私有根 CA 签发）==%b\n" "$C_BOLD" "$C_RESET"
    local raw_domains days key_type renew_days
    raw_domains="$(menu_prompt "请输入域名或 IP（多个用空格或逗号分隔，如 app.local *.app.local 127.0.0.1）" "")" || return 0
    if [ -z "$raw_domains" ]; then
        log_warn "未输入域名，已取消。"
        return 0
    fi
    days="$(menu_prompt "证书有效期（天）" "$DEFAULT_SELFSIGNED_DAYS")" || return 0
    key_type="$(menu_prompt "密钥类型（ec256 / ec384 / rsa2048 / rsa4096）" "$DEFAULT_KEY_TYPE")" || return 0
    renew_days="$(menu_prompt "到期前多少天自动续期" "$DEFAULT_RENEW_DAYS")" || return 0

    local normalized args=()
    normalized="$(printf '%s' "$raw_domains" | tr ',' ' ')"
    local d
    for d in $normalized; do
        [ -n "$d" ] || continue
        args+=(-d "$d")
    done
    args+=(--days "$days" --key-type "$key_type" --renew-days "$renew_days" --out-dir "$out_dir")
    printf "\n"
    ( cmd_selfsigned "${args[@]}" ) || true
}

menu_acme() {
    local out_dir="$1"
    printf "\n%b== 申请 90 天公共受信任证书（Standalone 模式）==%b\n" "$C_BOLD" "$C_RESET"
    printf "%b提示：请确保域名已解析到本机公网 IP、已安装 socat 且 80 端口空闲。%b\n\n" "$C_DIM" "$C_RESET"

    local raw_domains ca email key_type renew_days http_port staging_ans
    raw_domains="$(menu_prompt "请输入域名（多个用空格或逗号分隔，如 example.com www.example.com）" "")" || return 0
    if [ -z "$raw_domains" ]; then
        log_warn "未输入域名，已取消。"
        return 0
    fi
    ca="$(menu_prompt "证书颁发机构（letsencrypt / zerossl）" "letsencrypt")" || return 0
    email="$(menu_prompt "联系邮箱（ZeroSSL 必填，Let's Encrypt 建议填写）" "")" || return 0
    key_type="$(menu_prompt "密钥类型（ec256 / ec384 / rsa2048 / rsa4096）" "$DEFAULT_KEY_TYPE")" || return 0
    renew_days="$(menu_prompt "到期前多少天自动续期" "$DEFAULT_RENEW_DAYS")" || return 0
    http_port="$(menu_prompt "Standalone 监听端口" "$DEFAULT_HTTP_PORT")" || return 0
    staging_ans="$(menu_prompt "是否使用 Let's Encrypt 测试环境（staging）？(y/N)" "N")" || return 0

    local normalized args=()
    normalized="$(printf '%s' "$raw_domains" | tr ',' ' ')"
    local d
    for d in $normalized; do
        [ -n "$d" ] || continue
        args+=(-d "$d")
    done
    args+=(--ca "$ca" --key-type "$key_type" --renew-days "$renew_days" --http-port "$http_port" --out-dir "$out_dir")
    [ -n "$email" ] && args+=(--email "$email")
    case "$staging_ans" in
        y|Y|yes|YES) args+=(--staging) ;;
    esac

    printf "\n"
    ( cmd_acme "${args[@]}" ) || true
}

menu_renew() {
    local out_dir="$1"
    printf "\n%b== 检查并续期证书 ==%b\n" "$C_BOLD" "$C_RESET"
    printf "  [1] 仅续期即将到期的证书（默认）\n"
    printf "  [2] 强制续期全部受管证书\n"
    printf "  [3] 强制续期指定单个主域名\n"
    printf "  [0] 返回\n"
    local sub
    sub="$(menu_prompt "请选择" "1")" || return 0
    printf "\n"
    case "$sub" in
        1) ( cmd_renew --out-dir "$out_dir" ) || true ;;
        2) ( cmd_renew --force --out-dir "$out_dir" ) || true ;;
        3)
            local dom
            dom="$(menu_prompt "请输入要强制续期的主域名" "")" || return 0
            [ -n "$dom" ] && ( cmd_renew --force -d "$dom" --out-dir "$out_dir" ) || true
            ;;
        0) return 0 ;;
        *) log_warn "无效选项: ${sub}" ;;
    esac
}

menu_ca() {
    local out_dir="$1"
    printf "\n%b== 本地私有根 CA 管理 ==%b\n" "$C_BOLD" "$C_RESET"
    printf "  [1] 查看根 CA 详情与信任库导入命令（默认）\n"
    printf "  [2] 初始化本地私有根 CA\n"
    printf "  [3] 强制重建根 CA（会覆盖旧根 CA）\n"
    printf "  [0] 返回\n"
    local sub
    sub="$(menu_prompt "请选择" "1")" || return 0
    printf "\n"
    case "$sub" in
        1)
            ( cmd_ca info --out-dir "$out_dir" ) || true
            ;;
        2|3)
            local cn days key_type
            cn="$(menu_prompt "根 CA 名称（CN）" "$DEFAULT_CA_CN")" || return 0
            days="$(menu_prompt "根 CA 有效期（天）" "$DEFAULT_CA_DAYS")" || return 0
            key_type="$(menu_prompt "根 CA 密钥类型（rsa4096 / ec384）" "$DEFAULT_CA_KEY_TYPE")" || return 0
            if [ "$sub" = "3" ]; then
                local confirm
                confirm="$(menu_prompt "重建会覆盖旧根 CA，确认继续？(y/N)" "N")" || return 0
                case "$confirm" in
                    y|Y|yes|YES) ( cmd_ca init --cn "$cn" --days "$days" --key-type "$key_type" --force --out-dir "$out_dir" ) || true ;;
                    *) log_info "已取消重建。" ;;
                esac
            else
                ( cmd_ca init --cn "$cn" --days "$days" --key-type "$key_type" --out-dir "$out_dir" ) || true
            fi
            ;;
        0) return 0 ;;
        *) log_warn "无效选项: ${sub}" ;;
    esac
}

menu_cron() {
    local out_dir="$1"
    printf "\n%b== 定时自动续期管理（crontab）==%b\n" "$C_BOLD" "$C_RESET"
    ( cmd_cron status --out-dir "$out_dir" ) || true
    printf "\n  [1] 开启 / 更新每日自动续期\n"
    printf "  [2] 关闭并移除自动续期任务\n"
    printf "  [0] 返回\n"
    local sub
    sub="$(menu_prompt "请选择" "1")" || return 0
    printf "\n"
    case "$sub" in
        1)
            local sched rdays
            sched="$(menu_prompt "cron 执行时间表达式" "30 3 * * *")" || return 0
            rdays="$(menu_prompt "统一续期阈值天数（留空则按各证书自身配置）" "")" || return 0
            if [ -n "$rdays" ]; then
                ( cmd_cron install --schedule "$sched" --renew-days "$rdays" --out-dir "$out_dir" ) || true
            else
                ( cmd_cron install --schedule "$sched" --out-dir "$out_dir" ) || true
            fi
            ;;
        2)
            ( cmd_cron remove --out-dir "$out_dir" ) || true
            ;;
        0) return 0 ;;
        *) log_warn "无效选项: ${sub}" ;;
    esac
}

menu_logs() {
    local out_dir="$1"
    local log_file="$out_dir/renew.log"
    printf "\n%b== 续期日志（%s，最近 40 行）==%b\n\n" "$C_BOLD" "$log_file" "$C_RESET"
    if [ -f "$log_file" ]; then
        tail -n 40 "$log_file"
    else
        log_info "暂无续期日志文件（${log_file}）。"
    fi
}

menu_delete() {
    local out_dir="$1"
    printf "\n%b== 删除受管证书 ==%b\n\n" "$C_BOLD" "$C_RESET"
    local domains=()
    local meta_file
    if [ -d "$out_dir" ]; then
        for meta_file in "$out_dir"/*/meta.conf; do
            [ -f "$meta_file" ] || continue
            load_meta "$meta_file"
            domains+=("$META_PRIMARY_DOMAIN")
        done
    fi

    if [ ${#domains[@]} -eq 0 ]; then
        log_info "当前没有可删除的受管证书。"
        return 0
    fi

    local i=1 d
    for d in "${domains[@]}"; do
        printf "  [%d] %s\n" "$i" "$d"
        i=$((i + 1))
    done
    printf "  [0] 返回\n"

    local idx
    idx="$(menu_prompt "请输入要删除的编号" "0")" || return 0
    [ "$idx" != "0" ] || return 0
    if ! is_uint "$idx" || [ "$idx" -lt 1 ] || [ "$idx" -gt ${#domains[@]} ]; then
        log_warn "无效编号: ${idx}"
        return 0
    fi

    local target_domain="${domains[$((idx - 1))]}"
    printf "\n"
    ( cmd_delete -d "$target_domain" --out-dir "$out_dir" ) || true
}

cmd_menu() {
    local out_dir="$DEFAULT_CERT_DIR"
    while [ $# -gt 0 ]; do
        case "$1" in
            --out-dir)
                [ $# -ge 2 ] || die "$1 需要参数"
                out_dir="$2"; shift 2 ;;
            -h|--help)
                show_usage; exit 0 ;;
            *)
                die "未知参数: ${1}（运行 $0 help 查看用法）" ;;
        esac
    done

    local choice=""
    while true; do
        menu_render_dashboard "$out_dir"
        printf "%b请选择操作 [0-8]: %b" "$C_BOLD" "$C_RESET"
        if ! read -r choice; then
            printf "\n"
            break
        fi
        case "$choice" in
            1) menu_selfsigned "$out_dir"; menu_pause ;;
            2) menu_acme "$out_dir"; menu_pause ;;
            3) printf "\n"; ( cmd_list --out-dir "$out_dir" ) || true; menu_pause ;;
            4) menu_renew "$out_dir"; menu_pause ;;
            5) menu_ca "$out_dir"; menu_pause ;;
            6) menu_cron "$out_dir"; menu_pause ;;
            7) menu_logs "$out_dir"; menu_pause ;;
            8) menu_delete "$out_dir"; menu_pause ;;
            0|q|Q)
                log_info "已退出 certctl 控制台。"
                break
                ;;
            '') continue ;;
            *)
                log_warn "无效选项: ${choice}（请输入 0-8）"
                menu_pause
                ;;
        esac
    done
}

show_usage() {
    cat <<EOF
${C_BOLD}certctl.sh${C_RESET} - Linux 本地私有 CA 自签 & 90 天证书申请与自动续期脚本

用法:
  $0                                    无参数运行时自动进入交互式菜单控制台
  $0 menu       [--out-dir <目录>]      打开终端交互式菜单控制台
  $0 ca         <init|info> [选项]      初始化或查看本地私有根 CA
  $0 selfsigned -d <域名/IP> [选项]     使用本地私有根 CA 签发自签证书（支持多域名/通配符/IP）
  $0 acme       -d <域名>    [选项]     申请 90 天免费证书（Standalone 80 端口验证）
  $0 renew      [选项]                  检查所有受管证书，到期前自动更新
  $0 list       [--out-dir <目录>]      查看所有受管证书状态与剩余天数
  $0 delete     -d <主域名> [-y]        删除指定受管证书
  $0 cron       <install|status|remove> 管理每日自动续期定时任务（crontab）
  $0 install-acme [--email <邮箱>]      手动安装 acme.sh（申请 90 天证书时也会自动安装）

通用选项:
  -d, --domain <名称>       域名或 IP，可重复多次（第一个为主域名）
  --key-type <类型>         密钥类型: ec256(默认) | ec384 | rsa2048 | rsa4096
  --renew-days <天数>       到期前多少天触发自动续期（默认: ${DEFAULT_RENEW_DAYS}）
  --out-dir <目录>          证书保存根目录（默认: ${DEFAULT_CERT_DIR}）

根 CA 选项 (ca init):
  --cn "<名称>"             根 CA 通用名（默认: "${DEFAULT_CA_CN}"）
  --days <天数>             根 CA 有效期（默认: ${DEFAULT_CA_DAYS} 天 / 10 年）
  --key-type <类型>         根 CA 密钥类型（默认: ${DEFAULT_CA_KEY_TYPE}）
  --force, -f               强制重新生成根 CA（会覆盖旧根 CA）

自签证书选项 (selfsigned):
  --days <天数>             自签证书有效期（默认: ${DEFAULT_SELFSIGNED_DAYS} 天）

90 天证书选项 (acme，Standalone 模式):
  --ca <机构>               letsencrypt(默认) | zerossl
  --email, -m <邮箱>        注册邮箱（ZeroSSL 必填，Let's Encrypt 建议填写）
  --http-port <端口>        Standalone 监听端口（默认: ${DEFAULT_HTTP_PORT}）
  --staging                 使用 Let's Encrypt 测试环境（避免触发正式频控）

续期选项 (renew):
  --force, -f               忽略剩余天数强制续期
  -d, --domain <主域名>     仅续期指定主域名

定时任务选项 (cron install):
  --schedule "<表达式>"     cron 表达式（默认: "30 3 * * *"，每天 03:30 检查）
  --log-file <路径>         续期日志路径（默认: <out-dir>/renew.log）

示例:
  # 1. 初始化本地私有根 CA（可选，直接签发自签证书时也会自动创建）
  $0 ca init --cn "My Internal Root CA"

  # 2. 签发自签证书（支持域名、通配符与 IP）
  $0 selfsigned -d app.internal -d "*.app.internal" -d 192.168.1.10 --days 365

  # 3. 申请 90 天 Let's Encrypt 证书（需确保 80 端口空闲且域名已解析到本机）
  $0 acme -d example.com -d www.example.com --email admin@example.com

  # 4. 安装 crontab 每日自动检查并在到期前 30 天自动续期
  $0 cron install
EOF
}

# ---------- 入口 ----------

main() {
    if [ $# -eq 0 ]; then
        if [ -t 0 ]; then
            cmd_menu
        else
            show_usage
        fi
        return 0
    fi
    local subcmd="$1"
    shift || true
    case "$subcmd" in
        menu|ui)          cmd_menu "$@" ;;
        ca)               cmd_ca "$@" ;;
        selfsigned|self)  cmd_selfsigned "$@" ;;
        acme|90d|le)      cmd_acme "$@" ;;
        renew)            cmd_renew "$@" ;;
        list|ls|status)   cmd_list "$@" ;;
        delete|rm)        cmd_delete "$@" ;;
        cron)             cmd_cron "$@" ;;
        install-acme)     cmd_install_acme "$@" ;;
        help|-h|--help)   show_usage ;;
        *)                die "未知子命令: ${subcmd}（运行 $0 help 查看帮助）" ;;
    esac
}

main "$@"
