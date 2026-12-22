#!/usr/bin/env bash
#
# server-security-check.sh —— Linux 服务器安全体检脚本（中文报告）
#
# 版本：1.2.0
# 日期：2026-12-22
#
# 支持系统：Debian 11/12/13，Ubuntu 20.04/22.04/24.04/26.04
#           （RHEL/Rocky/Alma/CentOS 可运行，部分检查项会跳过）
# 检查内容：端口与防火墙、SSH 登录、系统漏洞与补丁、入侵痕迹与攻击记录、账户与系统加固
# 生成报告：HTML（浏览器查看）+ TXT（终端查看）
#
# 用法：  sudo bash server-security-check.sh [选项]
#   -o, --output DIR    报告保存目录（默认：当前目录）
#   -d, --days N        分析最近 N 天的登录日志（默认：7）
#   -w, --web-dir DIR   额外扫描的网站目录，可重复使用
#       --offline       不联网刷新软件源索引，只用本机已有索引
#   -q, --quiet         终端只显示结论和报告路径
#   -v, --version       显示版本号和日期
#   -h, --help          显示帮助
#
# 退出码：0=无中危及以上问题  1=有中危问题  2=有高危或严重问题  3=脚本无法运行
#
# 本脚本只做检查，不修改系统配置、不删除文件、不结束进程。软件源索引下载到临时目录，
# 用完即删。唯一例外：/run/sshd 不存在时会创建这个空目录，否则 sshd 无法输出生效配置。

set -u
set -o pipefail
shopt -s lastpipe            # 让“命令 | section”在当前 shell 执行，否则写入的数组会丢失
export LC_ALL=C
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
umask 077

VERSION="1.2.0"
VERSION_DATE="2026-12-22"    # 脚本发布日期
RULES_DATE="2026-12-22"      # 内置漏洞规则与系统支持期限的更新日期
OUT_DIR="."
DAYS=7
OFFLINE=0
QUIET=0
WEB_DIRS=()

usage() {   # 不读取 $0，这样通过 curl 管道执行时也能显示
  cat <<'EOF'
server-security-check.sh —— Linux 服务器安全体检脚本（中文报告）

用法：  sudo bash server-security-check.sh [选项]
        curl -fsSL 脚本地址 | sudo bash -s -- [选项]

  -o, --output DIR    报告保存目录（默认：当前目录）
  -d, --days N        分析最近 N 天的登录日志（默认：7）
  -w, --web-dir DIR   额外扫描的网站目录，可重复使用
      --offline       不联网刷新软件源索引，只用本机已有索引
  -q, --quiet         终端只显示结论和报告路径
  -v, --version       显示版本号和日期
  -h, --help          显示帮助
EOF
}
die()   { printf '错误：%s\n' "$*" >&2; exit 3; }

while [ $# -gt 0 ]; do
  case "$1" in
    -o|--output)  [ $# -ge 2 ] || die "$1 需要一个参数"; OUT_DIR=$2; shift 2 ;;
    -d|--days)    [ $# -ge 2 ] || die "$1 需要一个参数"; DAYS=$2; shift 2 ;;
    -w|--web-dir) [ $# -ge 2 ] || die "$1 需要一个参数"; WEB_DIRS+=("$2"); shift 2 ;;
    --offline)    OFFLINE=1; shift ;;
    -q|--quiet)   QUIET=1; shift ;;
    -v|--version) echo "server-security-check.sh $VERSION（$VERSION_DATE）"; exit 0 ;;
    -h|--help)    usage; exit 0 ;;
    *)            die "未知选项：$1（使用 --help 查看帮助）" ;;
  esac
done

[[ $DAYS =~ ^[1-9][0-9]{0,3}$ ]] || die "--days 必须是 1 到 9999 的整数"
[ "$(uname -s)" = Linux ]        || die "只支持 Linux 系统"
[ "$(id -u)" -eq 0 ]             || die "需要 root 权限，请在 bash 前加上 sudo"
mkdir -p "$OUT_DIR" 2>/dev/null && [ -w "$OUT_DIR" ] || die "报告目录不可写：$OUT_DIR"
OUT_DIR=$(cd "$OUT_DIR" && pwd)

TMP=$(mktemp -d) || die "无法创建临时目录"
trap 'rm -rf "$TMP"' EXIT
trap 'exit 3' INT TERM

# ───────────────────────── 基础函数 ─────────────────────────

has()  { command -v "$1" >/dev/null 2>&1; }
step() { [ "$QUIET" -eq 1 ] || printf '  → %s\n' "$*" >&2; }

# 去掉控制字符：日志中的用户名由攻击者控制，可能夹带终端转义序列
clean() { tr -d '\000-\010\013-\037\177'; }
esc()   { sed -e 's/&/\&amp;/g' -e 's/</\&lt;/g' -e 's/>/\&gt;/g' -e 's/"/\&quot;/g'; }

C_PORT="端口与防火墙"
C_SSH="SSH 登录安全"
C_VULN="系统漏洞与补丁"
C_INTR="入侵痕迹与攻击"
C_SYS="账户与系统加固"
CATS=("$C_PORT" "$C_SSH" "$C_VULN" "$C_INTR" "$C_SYS")

LEVEL_NAME=([4]="严重" [3]="高危" [2]="中危" [1]="低危" [0]="通过" [9]="未检查")
LEVEL_CLASS=([4]=crit [3]=high [2]=mid [1]=low [0]=ok [9]=skip)

F_LEVEL=(); F_CAT=(); F_TITLE=(); F_DETAIL=(); F_FIX=()
S_TITLE=(); S_BODY=()

# add 等级 分类 标题 现象 建议
add() {
  F_LEVEL+=("$1"); F_CAT+=("$2")
  F_TITLE+=("$(printf '%s' "$3" | clean)")
  F_DETAIL+=("$(printf '%s' "${4:-}" | clean)")
  F_FIX+=("${5:-}")
}
ok()      { add 0 "$1" "$2" "${3:-}"; }
skip()    { add 9 "$1" "$2" "${3:-}"; }
section() { S_TITLE+=("$1"); S_BODY+=("$(clean)"); }   # 正文从标准输入读取

# 最多显示 N 行，超出时注明总数
limit() {
  awk -v n="$1" 'NR<=n{print} END{if(NR>n) printf "……共 %d 条，仅显示前 %d 条\n", NR, n}'
}

count_level() {   # count_level 等级 [分类]
  local i n=0
  for i in "${!F_LEVEL[@]}"; do
    [ "${F_LEVEL[$i]}" = "$1" ] || continue
    [ -z "${2:-}" ] || [ "${F_CAT[$i]}" = "$2" ] || continue
    n=$((n + 1))
  done
  echo "$n"
}

# ───────────────────────── 系统信息 ─────────────────────────

os_field() { sed -n "s/^$1=//p" /etc/os-release 2>/dev/null | head -1 | tr -d "\"'"; }
OS_ID=$(os_field ID); OS_VER=$(os_field VERSION_ID); OS_NAME=$(os_field PRETTY_NAME)
: "${OS_ID:=unknown}" "${OS_VER:=unknown}" "${OS_NAME:=未知系统}"
KERNEL=$(uname -r)
HOST=$(hostname 2>/dev/null || cat /proc/sys/kernel/hostname)
NOW=$(date '+%Y-%m-%d %H:%M:%S %Z')
TODAY=$(date +%Y%m%d)
IPS=""
has ip && IPS=$(ip -o addr show scope global 2>/dev/null | awk '{sub(/\/.*/,"",$4); printf "%s ", $4}')
UPTIME=$(awk '{d=int($1/86400); h=int($1%86400/3600); printf "%d 天 %d 小时", d, h}' /proc/uptime)

IN_CONTAINER=0
if has systemd-detect-virt && systemd-detect-virt -cq 2>/dev/null; then IN_CONTAINER=1
elif [ -f /.dockerenv ] || [ -f /run/.containerenv ]; then IN_CONTAINER=1; fi

PKG=none
if has apt-get && has dpkg-query; then PKG=apt
elif has dnf; then PKG=dnf
elif has yum; then PKG=yum; fi

# ───────────────────────── 1. 端口与防火墙 ─────────────────────────

FW_ACTIVE=0; FW_NAME=""

check_firewall() {
  local st rules
  if has ufw; then
    st=$(ufw status verbose 2>/dev/null)
    if grep -q '^Status: active' <<<"$st"; then
      FW_NAME="ufw"
      grep -qE '^Default: (deny|reject) \(incoming\)' <<<"$st" && FW_ACTIVE=1
      section "防火墙规则（ufw）" <<<"$st"
    fi
  fi
  if [ -z "$FW_NAME" ] && has firewall-cmd && [ "$(firewall-cmd --state 2>/dev/null)" = running ]; then
    FW_NAME="firewalld"; FW_ACTIVE=1
    firewall-cmd --list-all 2>/dev/null | section "防火墙规则（firewalld）"
  fi
  if [ -z "$FW_NAME" ] && has iptables; then
    rules=$(iptables -S INPUT 2>/dev/null)
    if grep -qE '^-P INPUT DROP|^-A INPUT -j (DROP|REJECT)' <<<"$rules"; then
      FW_NAME="iptables"; FW_ACTIVE=1
      section "防火墙规则（iptables INPUT）" <<<"$rules"
    fi
  fi
  if [ -z "$FW_NAME" ] && has nft; then
    rules=$(nft list ruleset 2>/dev/null)
    if grep -qE 'hook input .*policy drop' <<<"$rules"; then
      FW_NAME="nftables"; FW_ACTIVE=1
      limit 120 <<<"$rules" | section "防火墙规则（nftables）"
    fi
  fi

  if [ "$FW_ACTIVE" -eq 1 ]; then
    ok "$C_PORT" "本机防火墙已启用（$FW_NAME，默认拒绝入站）"
    if [[ $FW_NAME == ufw || $FW_NAME == iptables ]] && has ip6tables &&
       ip -6 -o addr show scope global 2>/dev/null | grep -q inet6 &&
       ! ip6tables -S INPUT 2>/dev/null | grep -qE '^-P INPUT DROP|^-A INPUT -j (DROP|REJECT)'; then
      add 2 "$C_PORT" "IPv6 没有防火墙保护" \
        "服务器有全局 IPv6 地址，但 ip6tables 的 INPUT 链没有默认拒绝，IPv4 规则对 IPv6 不生效。" \
        "ufw 用户：在 /etc/default/ufw 中设置 IPV6=yes，然后执行 ufw reload。iptables 用户：为 ip6tables 配置同样的规则。"
    fi
  elif [ -n "$FW_NAME" ]; then
    add 2 "$C_PORT" "防火墙已启用，但默认允许入站" "$FW_NAME 正在运行，默认策略不是拒绝，未列出的端口全部放行。" \
      "先放行 SSH 端口，再执行：ufw default deny incoming"
  else
    add 2 "$C_PORT" "未发现生效的本机防火墙" \
      "ufw、firewalld、iptables、nftables 都没有默认拒绝入站的规则。如果云厂商安全组已限制端口，风险会降低，但脚本无法看到安全组。" \
      "先放行 SSH 再启用，避免把自己锁在外面：
ufw allow ${SSH_PORTS:-22}/tcp
ufw allow 80,443/tcp
ufw enable
同时在云控制台核对安全组规则。"
  fi
}

# 端口|等级|服务|风险说明
PORT_RULES='21|2|FTP|密码明文传输
23|3|Telnet|密码明文传输
111|2|rpcbind|可被用于反射攻击和信息收集
139|3|Samba|文件共享不应对公网开放
445|3|Samba|文件共享不应对公网开放
873|3|rsync|常因未设密码导致数据泄露
1433|3|SQL Server|数据库不应对公网开放
1521|3|Oracle|数据库不应对公网开放
2049|3|NFS|文件共享不应对公网开放
2375|4|Docker API（无加密）|访问者可直接取得宿主机 root 权限
2379|4|etcd|可读取集群密钥
3306|3|MySQL/MariaDB|数据库不应对公网开放
3389|3|远程桌面|常见爆破目标
5432|3|PostgreSQL|数据库不应对公网开放
5601|2|Kibana|管理界面不应对公网开放
5672|2|RabbitMQ|消息队列不应对公网开放
5900|3|VNC|认证强度弱，常见爆破目标
5901|3|VNC|认证强度弱，常见爆破目标
5984|3|CouchDB|数据库不应对公网开放
6379|4|Redis|未授权访问可写入 SSH 公钥并控制服务器
8006|2|Proxmox VE 管理界面|管理界面应只允许内网或 VPN 访问
8500|3|Consul|未授权访问可执行命令
8888|2|宝塔面板/Jupyter|管理界面不应对公网开放
9000|2|PHP-FPM/Portainer 等|PHP-FPM 暴露时可被远程执行代码
9090|2|Prometheus/Cockpit|管理界面不应对公网开放
9200|4|Elasticsearch|未授权访问可读取或删除全部数据
10000|2|Webmin|管理界面不应对公网开放
10250|4|Kubelet API|可在容器内执行命令
11211|4|Memcached|数据泄露，并可被用于放大攻击
15672|2|RabbitMQ 管理界面|管理界面不应对公网开放
27017|4|MongoDB|未授权访问可读取或删除全部数据'

check_ports() {
  local proto addr port proc scope rule lvl name risk note n_all=0 n_risk=0
  if ! has ss; then
    skip "$C_PORT" "监听端口检查" "系统缺少 ss 命令，请安装 iproute2 后重试。"; return
  fi
  ss -H -tulnp 2>/dev/null | awk '
    { proto=$1; local=$5; proc="-"
      if (match($0, /users:\(\("[^"]*"/)) proc=substr($0, RSTART+9, RLENGTH-10)
      p=local; sub(/.*:/, "", p)
      a=substr(local, 1, length(local)-length(p)-1); gsub(/[][]/, "", a)
      sub(/%.*/, "", a)
      if (a ~ /^127\./ || a=="::1" || a ~ /^::ffff:127\./) s="local"
      else if (a=="*" || a=="0.0.0.0" || a=="::") s="all"
      else if (a ~ /^(10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.|169\.254\.|f[cd]|fe80)/) s="private"
      else s="public"
      if (!seen[proto,p,proc,s]++) print proto "\t" p "\t" proc "\t" s "\t" a }' |
    sort -t "$(printf '\t')" -k4,4 -k2,2n > "$TMP/ports"

  while IFS=$'\t' read -r proto port proc scope addr; do
    [ "$scope" = local ] && continue
    n_all=$((n_all + 1))
    rule=$(grep -E "^$port\|" <<<"$PORT_RULES") || continue
    [ "$proto" = udp ] && [[ ! $port =~ ^(111|2049|11211)$ ]] && continue
    IFS='|' read -r _ lvl name risk <<<"$rule"
    note=""
    if [ "$scope" = private ]; then
      lvl=$((lvl > 2 ? lvl - 2 : 1)); note="只监听内网地址 $addr，公网一般无法直接访问。"
    elif [ "$proc" = docker-proxy ]; then
      note="由 Docker 发布，流量会绕过 ufw 规则。"
    elif [ "$FW_ACTIVE" -eq 1 ]; then
      lvl=$((lvl - 1)); note="本机防火墙默认拒绝入站，请确认没有放行这个端口。"
    fi
    n_risk=$((n_risk + 1))
    add "$lvl" "$C_PORT" "$name 端口 $port/$proto 监听在非本机地址" \
      "进程：$proc；监听地址：$addr。风险：$risk。$note" \
      "不需要外部访问时，把服务改为监听 127.0.0.1。需要远程访问时，用防火墙和安全组限制来源 IP，或经 VPN/SSH 隧道访问，并确认服务已启用认证。$([ "$proc" = docker-proxy ] && printf '\nDocker 发布端口请改为：-p 127.0.0.1:%s:容器端口' "$port")"
  done < "$TMP/ports"

  [ "$n_risk" -eq 0 ] && ok "$C_PORT" "没有发现高风险服务端口对外监听"
  if [ "$n_all" -gt 15 ]; then
    add 1 "$C_PORT" "对外监听的端口较多（$n_all 个）" "端口越多，可被攻击的入口越多。完整清单见详细数据。" "逐个确认用途，停用不需要的服务。"
  fi
  {
    echo "范围：全部网卡 = 所有地址均可访问；是否能从公网访问还取决于防火墙和安全组"
    echo
    awk -F '\t' 'BEGIN{n["all"]="全部网卡"; n["public"]="公网地址"; n["private"]="内网地址"; n["local"]="仅本机"}
      {printf "%-5s %-6s %s  %-24s %s\n", $1, $2, n[$4], $5, $3}' "$TMP/ports"
  } | section "监听端口清单（协议 端口 范围 地址 进程）"
}

# ───────────────────────── 2. SSH 登录安全 ─────────────────────────

SSHD_CONF=""; SSH_PW=unknown; SSH_PORTS=""
sshv() { awk -v k="$1" '$1==k{print $2; exit}' <<<"$SSHD_CONF"; }

SSH_FIX_HEAD="写入 /etc/ssh/sshd_config.d/00-security.conf（文件名靠前才能优先生效）："
SSH_FIX_TAIL="执行 sshd -t 确认无误后，再执行 systemctl restart ssh（RHEL 系为 sshd）。保留当前会话，另开窗口测试能登录后再断开。"

check_ssh_config() {
  local root kbd v weak
  if ! has sshd; then ok "$C_SSH" "未安装 SSH 服务端"; return; fi
  [ -d /run/sshd ] || mkdir -m 0755 /run/sshd 2>/dev/null
  SSHD_CONF=$(sshd -T 2>/dev/null)
  [ -n "$SSHD_CONF" ] || SSHD_CONF=$(sshd -T -C user=root,host=localhost,addr=127.0.0.1 2>/dev/null)
  if [ -z "$SSHD_CONF" ]; then
    add 2 "$C_SSH" "无法读取 SSH 生效配置" "sshd -T 执行失败：$(sshd -T 2>&1 | head -2)" "执行 sshd -t 查看并修正配置错误，否则 SSH 服务重启后可能无法启动。"
    return
  fi

  SSH_PORTS=$(awk '$1=="port"{printf "%s%s", s, $2; s=","}' <<<"$SSHD_CONF")
  root=$(sshv permitrootlogin); SSH_PW=$(sshv passwordauthentication)
  kbd=$(sshv kbdinteractiveauthentication); [ -n "$kbd" ] || kbd=$(sshv challengeresponseauthentication)
  # 键盘交互认证经 PAM 同样可以用密码登录
  [ "$kbd" = yes ] && [ "$(sshv usepam)" = yes ] && SSH_PW=yes

  if [ "$(sshv permitemptypasswords)" = yes ]; then
    add 4 "$C_SSH" "SSH 允许空密码登录" "PermitEmptyPasswords 为 yes。" "$SSH_FIX_HEAD
PermitEmptyPasswords no
$SSH_FIX_TAIL"
  else ok "$C_SSH" "已禁止空密码登录"; fi

  if [ "$root" = yes ] && [ "$SSH_PW" = yes ]; then
    add 3 "$C_SSH" "root 可以用密码直接登录" "PermitRootLogin 为 yes，且密码登录已开启。root 是爆破最常用的用户名，密码一旦泄露即完全失守。" \
      "先确认密钥可以登录。$SSH_FIX_HEAD
PermitRootLogin prohibit-password
$SSH_FIX_TAIL"
  elif [ "$root" = yes ]; then
    add 1 "$C_SSH" "root 可以直接登录（仅密钥）" "PermitRootLogin 为 yes，密码登录已关闭。" "建议改为 PermitRootLogin prohibit-password，日常使用普通用户加 sudo。"
  else ok "$C_SSH" "root 不能用密码登录" "PermitRootLogin 为 $root"; fi

  if [ "$SSH_PW" = yes ]; then
    add 2 "$C_SSH" "SSH 允许密码登录" "密码登录可以被持续爆破。" \
      "先用 ssh-copy-id 配置密钥，并确认密钥可以登录。$SSH_FIX_HEAD
PasswordAuthentication no
KbdInteractiveAuthentication no
$SSH_FIX_TAIL
如果使用了动态口令等双因素认证，请保留 KbdInteractiveAuthentication。"
  else ok "$C_SSH" "已关闭密码登录，只允许密钥"; fi

  v=$(sshv strictmodes)
  [ "$v" = no ] && add 2 "$C_SSH" "SSH 未检查密钥文件权限" "StrictModes 为 no，其他用户可能篡改 authorized_keys。" "设置 StrictModes yes。"
  v=$(sshv maxauthtries)
  [ "${v:-6}" -gt 6 ] 2>/dev/null && add 1 "$C_SSH" "SSH 单次连接允许的认证次数过多" "MaxAuthTries 为 $v。" "设置 MaxAuthTries 4。"
  [ "$(sshv x11forwarding)" = yes ] && add 1 "$C_SSH" "SSH 开启了 X11 转发" "服务器通常不需要图形转发。" "设置 X11Forwarding no。"
  weak=$(awk '$1~/^(ciphers|macs|kexalgorithms)$/{print $2}' <<<"$SSHD_CONF" | tr ',' '\n' |
    grep -E '^(3des-cbc|arcfour.*|blowfish-cbc|cast128-cbc|aes(128|192|256)-cbc|hmac-md5.*|diffie-hellman-group(1|14|-exchange)-sha1)$' | sort -u | tr '\n' ' ')
  if [ -n "$weak" ]; then
    add 1 "$C_SSH" "SSH 启用了过时的加密算法" "$weak" "删除 sshd 配置中自定义的 Ciphers、MACs、KexAlgorithms，恢复系统默认值。"
  else ok "$C_SSH" "未启用已知的弱加密算法"; fi

  if grep -rqsiE '^[[:space:]]*Match[[:space:]]' /etc/ssh/sshd_config /etc/ssh/sshd_config.d/; then
    add 1 "$C_SSH" "SSH 配置含有 Match 条件块" "特定用户或来源 IP 的规则可能与上述全局结果不同。" "人工核对 /etc/ssh/sshd_config 及 sshd_config.d 中的 Match 段。"
  fi
  grep -E '^(port|listenaddress|permitrootlogin|passwordauthentication|kbdinteractiveauthentication|challengeresponseauthentication|pubkeyauthentication|permitemptypasswords|maxauthtries|logingracetime|x11forwarding|allowusers|allowgroups|denyusers|authorizedkeysfile) ' \
    <<<"$SSHD_CONF" | section "SSH 生效配置（sshd -T）"
}

check_bruteforce_guard() {
  local s found=""
  has sshd || return
  for s in fail2ban crowdsec sshguard; do
    if has systemctl && systemctl is-active --quiet "$s" 2>/dev/null; then found="$found$s "; fi
  done
  if [ -n "$found" ]; then
    ok "$C_SSH" "防爆破服务正在运行：$found"
    if [[ $found == *fail2ban* ]] && has fail2ban-client; then
      fail2ban-client status sshd 2>/dev/null | section "fail2ban 封禁情况（sshd）"
    fi
  elif [ "$SSH_PW" = no ]; then
    add 1 "$C_SSH" "没有运行防爆破服务" "密码登录已关闭，爆破难以成功；防爆破服务可以减少日志噪音。" "可选：apt install fail2ban"
  else
    add 2 "$C_SSH" "没有运行防爆破服务" "未检测到 fail2ban、crowdsec 或 sshguard，攻击者可以不受限制地尝试密码。" \
      "apt install fail2ban && systemctl enable --now fail2ban
然后执行 fail2ban-client status sshd 确认已生效。"
  fi
}

check_ssh_keys() {
  local user home file n out="" perm seen="|"
  while IFS=: read -r user _ _ _ _ home _; do
    for file in "$home/.ssh/authorized_keys" "$home/.ssh/authorized_keys2"; do
      [ -s "$file" ] || continue
      [[ $seen == *"|$file|"* ]] && continue   # 多个账户可能共用主目录
      seen="$seen$file|"
      n=$(ssh-keygen -lf "$file" 2>/dev/null | awk '{k=$1" "$2; $1="";$2=""; print "    "k" "$0}')
      out="$out用户 $user：$file（修改时间 $(date -r "$file" '+%Y-%m-%d %H:%M')）
${n:-    （没有可识别的公钥）}
"
      perm=$(stat -L -c %a "$file")
      if (( 8#$perm & 8#022 )); then
        add 3 "$C_SSH" "用户 $user 的 authorized_keys 可被他人修改" "$file 权限为 $perm。" "chmod 600 '$file'，并核对其中的公钥。"
      fi
      if [ -n "$(find -L "$file" -mtime "-$DAYS" 2>/dev/null)" ]; then
        add 2 "$C_INTR" "用户 $user 的 SSH 公钥最近 $DAYS 天内有变动" "$file 修改于 $(date -r "$file" '+%Y-%m-%d %H:%M')。植入公钥是常见的后门手段；新开通的服务器出现此项属正常。" "核对详细数据中的公钥指纹，删除不认识的公钥。"
      fi
    done
  done < /etc/passwd
  printf '%s' "${out:-没有找到 authorized_keys 文件}" | section "可以登录本机的 SSH 公钥"
}

# ───────────────────────── 3. 系统漏洞与补丁 ─────────────────────────

# 系统版本|免费安全更新截止日期
EOL_RULES='ubuntu:18.04|20230531
ubuntu:20.04|20250531
ubuntu:22.04|20270531
ubuntu:24.04|20290531
ubuntu:25.10|20260731
ubuntu:26.04|20310531
ubuntu:26.10|20270731
debian:10|20240630
debian:11|20260831
debian:12|20280630
debian:13|20300630
centos:7|20240630
centos:8|20211231'

check_eol() {
  local eol d
  eol=$(awk -F'|' -v k="$OS_ID:$OS_VER" '$1==k{print $2}' <<<"$EOL_RULES")
  if [ -z "$eol" ]; then
    skip "$C_VULN" "系统支持期限" "内置规则没有收录 $OS_NAME，请到官网确认是否仍有安全更新。"; return
  fi
  d="${eol:0:4}-${eol:4:2}-${eol:6:2}"
  if [ "$TODAY" -gt "$eol" ]; then
    add 3 "$C_VULN" "系统版本已停止免费安全更新" "$OS_NAME 的安全更新已于 $d 前后结束，新漏洞不会再有补丁。" \
      "备份后升级到受支持的版本。Ubuntu 可用 Ubuntu Pro 延长支持（已启用则可忽略此项）；Debian 可考虑 Extended LTS。"
  elif [ "$(( ($(date -d "$eol" +%s) - $(date +%s)) / 86400 ))" -lt 180 ]; then
    add 1 "$C_VULN" "系统版本即将停止安全更新" "$OS_NAME 的安全更新将于 $d 前后结束。" "开始规划升级。"
  else ok "$C_VULN" "系统版本仍在安全支持期内" "$OS_NAME，支持到 $d 前后"; fi
}

check_updates_apt() {
  local opts=(-o Debug::NoLocking=true) fresh=0 sim sec n_sec n_all age newest f key lvl
  if [ "$OFFLINE" -eq 0 ]; then
    step "下载最新软件源索引到临时目录（最长 3 分钟）"
    mkdir -p "$TMP/lists/partial"
    local topts=("${opts[@]}" -o "Dir::State::Lists=$TMP/lists" -o Dir::Cache::pkgcache= -o Dir::Cache::srcpkgcache=
                 -o APT::Sandbox::User=root -o Acquire::Retries=1 -o Acquire::http::Timeout=20 -o Acquire::https::Timeout=20)
    timeout 180 apt-get update -qq "${topts[@]}" >/dev/null 2>&1
    for f in "$TMP"/lists/*security*Release; do [ -s "$f" ] && fresh=1; done
    [ "$fresh" -eq 1 ] && opts=("${topts[@]}")
  fi

  if [ "$fresh" -eq 0 ]; then
    if ! compgen -G '/var/lib/apt/lists/*_Packages*' >/dev/null; then
      add 2 "$C_VULN" "无法判断是否缺少安全补丁" "软件源索引下载失败，本机也没有可用的索引。" "检查网络和软件源配置，执行 apt update 后重新运行脚本。"
      return
    fi
    newest=$(stat -c %Y /var/lib/apt/periodic/update-success-stamp /var/lib/apt/lists /var/lib/apt/lists/partial 2>/dev/null | sort -n | tail -1)
    age=$(( ($(date +%s) - ${newest:-0}) / 86400 ))
    if [ "$age" -ge 3 ]; then
      add 2 "$C_VULN" "软件源索引已 $age 天没有更新" "本次使用的是旧索引，下面的补丁统计可能遗漏最新漏洞。" "执行 apt update 后重新运行脚本。"
    fi
    if ! compgen -G '/var/lib/apt/lists/*security*Release' >/dev/null; then
      add 3 "$C_VULN" "没有找到安全更新源" "软件源索引中没有 security 仓库，系统可能收不到安全补丁。" "检查 /etc/apt/sources.list 和 /etc/apt/sources.list.d/ 是否包含 security 源。"
    fi
  fi

  if ! sim=$(timeout 120 apt-get -s "${opts[@]}" dist-upgrade 2>"$TMP/apt.err"); then
    add 2 "$C_VULN" "无法计算待安装的更新" "$(head -3 "$TMP/apt.err")" "执行 apt --fix-broken install 修复软件包状态后重试。"; return
  fi
  n_all=$(grep -c '^Inst ' <<<"$sim")
  sec=$(grep '^Inst ' <<<"$sim" | grep -i security |
    awk '{old="新安装"; if ($3 ~ /^\[/) {old=$3; gsub(/[][]/,"",old)}; new=$0; sub(/^[^(]*\(/,"",new); sub(/ .*/,"",new); printf "%-36s %s → %s\n", $2, old, new}')
  n_sec=$(grep -c . <<<"$sec")
  if [ "$n_sec" -gt 0 ]; then
    key=$(grep -oE '^(linux-image[^ ]*|libc6|openssh-server|openssl|libssl[^ ]*|sudo|systemd|nginx[^ ]*|apache2|php[0-9.]*-fpm|mysql-server[^ ]*|mariadb-server|docker[^ ]*|containerd[^ ]*|bind9|exim4[^ ]*) ' <<<"$sec" | tr -d '\n')
    lvl=2; [ -n "$key" ] && lvl=3
    add "$lvl" "$C_VULN" "有 $n_sec 个安全更新没有安装" \
      "${key:+其中包含关键组件：$key。}完整清单见详细数据。" \
      "建议先创建快照，然后执行：
apt update && apt full-upgrade
涉及内核或 glibc 时需要重启服务器。"
    limit 60 <<<"$sec" | section "待安装的安全更新（软件包 当前版本 → 新版本）"
  else ok "$C_VULN" "没有待安装的安全更新" "其他普通更新 $n_all 个"; fi

  if [ "$(apt-config dump APT::Periodic::Unattended-Upgrade 2>/dev/null | grep -o '"[^"]*"' | tr -d '"')" = 1 ] &&
     dpkg-query -W -f='${Status}' unattended-upgrades 2>/dev/null | grep -q 'ok installed'; then
    ok "$C_VULN" "已开启自动安全更新"
  else
    add 1 "$C_VULN" "未开启自动安全更新" "补丁需要人工安装，容易遗漏。" "apt install unattended-upgrades && dpkg-reconfigure -plow unattended-upgrades"
  fi
}

check_updates_rpm() {
  local list n rc
  list=$(timeout 180 "$PKG" -q updateinfo list security 2>/dev/null); rc=$?
  if [ "$rc" -ne 0 ]; then skip "$C_VULN" "安全更新检查" "$PKG updateinfo 执行失败，请手动执行：$PKG check-update --security"; return; fi
  n=$(grep -c . <<<"$list")
  if [ "$n" -gt 0 ]; then
    add 3 "$C_VULN" "有 $n 条安全更新没有安装" "完整清单见详细数据。CentOS 官方源不提供安全公告数据，结果可能偏少。" "$PKG upgrade --security"
    limit 60 <<<"$list" | section "待安装的安全更新"
  else
    skip "$C_VULN" "安全更新检查" "没有查到安全公告。部分软件源不提供公告数据，请再执行 $PKG check-update 确认。"
  fi
}

# CVE|软件包|系统|修复版本|等级|说明
CVE_RULES='CVE-2026-136270|libc6|ubuntu:22.04|2.35-0ubuntu3.19|3|glibc 本地提权
CVE-2026-136270|libc6|ubuntu:24.04|2.39-0ubuntu8.13|3|glibc 本地提权
CVE-2026-136270|libc6|ubuntu:26.04|2.43-2ubuntu2.8|3|glibc 本地提权
CVE-2026-136270|libc6|ubuntu:26.10|2.44-1ubuntu2.2|3|glibc 本地提权
CVE-2026-136270|libc6|debian:12|2.36-9+deb12u15|3|glibc 本地提权
CVE-2026-136270|libc6|debian:13|2.41-12+deb13u6|3|glibc 本地提权
CVE-2024-6387|openssh-server|ubuntu:22.04|1:8.9p1-3ubuntu0.10|4|regreSSHion，OpenSSH 远程代码执行
CVE-2024-6387|openssh-server|ubuntu:24.04|1:9.6p1-3ubuntu13.3|4|regreSSHion，OpenSSH 远程代码执行
CVE-2024-6387|openssh-server|debian:12|1:9.2p1-2+deb12u3|4|regreSSHion，OpenSSH 远程代码执行
CVE-2025-32463|sudo|ubuntu:24.04|1.9.15p5-3ubuntu5.24.04.1|3|sudo chroot 本地提权'

check_known_cve() {
  local cve pkg os fixed lvl desc ver hit=0 tested=0
  [ "$PKG" = apt ] || return
  while IFS='|' read -r cve pkg os fixed lvl desc; do
    [ "$os" = "$OS_ID:$OS_VER" ] || continue
    ver=$(dpkg-query -W -f='${db:Status-Abbrev}${Version}\n' "$pkg" 2>/dev/null | sed -n 's/^ii *//p' | head -1)
    [ -n "$ver" ] || continue
    tested=$((tested + 1))
    if dpkg --compare-versions "$ver" lt "$fixed"; then
      hit=1
      add "$lvl" "$C_VULN" "存在已知漏洞 $cve（$desc）" "$pkg 当前版本 $ver，修复版本 $fixed。" "apt update && apt install --only-upgrade $pkg，然后重启服务器，确保所有进程用上新版本。"
    fi
  done <<<"$CVE_RULES"
  [ "$tested" -gt 0 ] && [ "$hit" -eq 0 ] && ok "$C_VULN" "重点软件漏洞已修复" "核对了 $tested 项内置规则，规则日期 $RULES_DATE"
}

tls_blocked() {
  ! grep -q '^tls ' /proc/modules 2>/dev/null && has modprobe &&
    modprobe -n -v tls 2>/dev/null | grep -qE '^install +(/usr)?/bin/(false|true)'
}

check_kernel() {
  local kver fixed newest cve="CVE-2026-145930" log
  if [ "$IN_CONTAINER" -eq 1 ]; then
    skip "$C_VULN" "内核漏洞" "当前是容器环境，内核由宿主机提供，请在宿主机上检查。"; return
  fi
  local tls_fix="安装发行版的新内核并重启。暂时不能更新时，可以禁用 tls 内核模块（会影响使用 kTLS 的程序）：
echo 'install tls /bin/false' > /etc/modprobe.d/disable-tls.conf
modprobe -r tls"
  local title="内核漏洞 $cve（Dirty Wrap，本地普通用户可提权为 root）"

  if [ "$OS_ID" = debian ]; then
    kver=$(uname -v | sed -n 's/.*Debian \([^ ]*\).*/\1/p')
    case "$kver" in 6.1.*) fixed=6.1.195-1 ;; 6.12.*) fixed=6.12.122-1 ;; *) fixed="" ;; esac
    if [ -z "$kver" ] || [ -z "$fixed" ]; then
      skip "$C_VULN" "$title" "内核 $KERNEL 不是 Debian 12/13 的标准内核，请查看内核提供方的公告。"
    elif dpkg --compare-versions "$kver" ge "$fixed"; then
      ok "$C_VULN" "$title：已修复" "正在运行 $kver"
    elif tls_blocked; then
      add 2 "$C_VULN" "$title：仅临时缓解" "正在运行 $kver，修复版本 $fixed。tls 模块已禁用。" "尽快更新内核并重启。"
    else
      add 3 "$C_VULN" "$title" "正在运行 $kver，修复版本 $fixed，漏洞利用代码已公开。" "$tls_fix"
    fi
  elif [ "$OS_ID" = ubuntu ] && ! uname -v | grep -q Ubuntu; then
    skip "$C_VULN" "$title" "内核 $KERNEL 不是 Ubuntu 官方内核，请查看内核提供方的公告。"
  elif [ "$OS_ID" = ubuntu ]; then
    log=$(zcat -f "/usr/share/doc/linux-image-$KERNEL/changelog.Debian.gz" "/usr/share/doc/linux-modules-$KERNEL/changelog.Debian.gz" 2>/dev/null | grep -m1 -F "$cve")
    if [ -n "$log" ]; then ok "$C_VULN" "$title：已修复" "内核 $KERNEL 的更新日志包含此修复"
    elif tls_blocked; then ok "$C_VULN" "$title：已临时缓解" "tls 模块已禁用"
    else
      add 2 "$C_VULN" "$title：未确认已修复" \
        "内核 $KERNEL 的更新日志中没有找到此修复。规则编写时（$RULES_DATE）Ubuntu 尚未发布补丁；如果内核是之后更新的，请以官方页面为准：https://ubuntu.com/security/$cve" "$tls_fix"
    fi
  fi

  # 只比较同一类内核，避免 generic/cloud/pve 混比
  newest=$(find /boot -maxdepth 1 -name 'vmlinuz-*' 2>/dev/null | sed 's|.*/vmlinuz-||' |
    grep -E -- "$(sed -E 's/^[0-9][0-9.+-]*//' <<<"$KERNEL" | sed 's/[.+]/\\&/g')\$" | sort -V | tail -1)
  if [ -f /var/run/reboot-required ] || { [ -n "$newest" ] && [ "$newest" != "$KERNEL" ] &&
       [ "$(printf '%s\n%s\n' "$newest" "$KERNEL" | sort -V | tail -1)" = "$newest" ]; }; then
    add 2 "$C_VULN" "需要重启才能使更新生效" "正在运行内核 $KERNEL，已安装的最新内核 ${newest:-未知}。重启前旧漏洞仍然存在。" "选择合适的时间执行 reboot。"
  else ok "$C_VULN" "没有等待重启生效的更新"; fi

  local cpu
  cpu=$(grep -l '^Vulnerable' /sys/devices/system/cpu/vulnerabilities/* 2>/dev/null | sed 's|.*/||' | tr '\n' ' ')
  [ -n "$cpu" ] && add 1 "$C_VULN" "CPU 存在未完全缓解的硬件漏洞" "$cpu" "更新内核和 CPU 微码。云服务器由厂商在宿主机处理，通常无法自行修复。"
}

# ───────────────────────── 4. 入侵痕迹与攻击 ─────────────────────────

ATTACK_TOTAL=0; ATTACK_IPS=0; LOG_OK=0

collect_ssh_log() {   # 输出：时间<TAB>消息
  local f
  if has journalctl; then
    journalctl -q --no-pager -o short-iso --since "$DAYS days ago" -t sshd -t sshd-session -t sshd-auth > "$TMP/j.raw" 2>/dev/null
  fi
  for f in $(find /var/log -maxdepth 1 -type f \( -name 'auth.log*' -o -name 'secure*' \) -mtime "-$DAYS" 2>/dev/null | sort -r); do
    zcat -f "$f" 2>/dev/null
  done | grep -aE ' sshd(-session|-auth)?\[[0-9]+\]: ' > "$TMP/f.raw"
  touch "$TMP/j.raw"
  # 两个来源内容重复，取记录更多的一个
  if [ "$(wc -l < "$TMP/j.raw")" -ge "$(wc -l < "$TMP/f.raw")" ]; then f="$TMP/j.raw"; LOG_SRC="systemd 日志"
  else f="$TMP/f.raw"; LOG_SRC="/var/log 日志文件（可能包含略早于 $DAYS 天的记录）"; fi
  clean < "$f" | awk '
    match($0, / sshd(-session|-auth)?\[[0-9]+\]: /) {
      head=substr($0, 1, RSTART-1); msg=substr($0, RSTART+RLENGTH)
      n=split(head, a, " "); ts=(a[1] ~ /^[0-9][0-9][0-9][0-9]-/) ? substr(a[1],1,19) : a[1]" "a[2]" "a[3]
      sub(/T/, " ", ts); rep=1
      if (msg ~ /^message repeated [0-9]+ times: \[ /) {
        split(msg, b, " "); rep=b[3]+0; if (rep>1000) rep=1000
        sub(/^message repeated [0-9]+ times: \[ /, "", msg); sub(/\]$/, "", msg)
      }
      for (i=0; i<rep; i++) print ts "\t" msg
    }' > "$TMP/ssh.log"
  [ -s "$TMP/ssh.log" ] && LOG_OK=1
}

check_ssh_attack() {
  local ip n user method cnt last lvl top
  has sshd || return
  collect_ssh_log
  if [ "$LOG_OK" -eq 0 ]; then
    add 2 "$C_INTR" "没有找到 SSH 登录日志" "最近 $DAYS 天的 systemd 日志和 /var/log/auth.log 都没有 SSH 记录，无法判断是否遭到爆破。日志也可能被清除过。" "确认 systemd-journald 或 rsyslog 正在运行。新开通且从未用 SSH 登录的服务器可以忽略。"
    return
  fi

  # 取最后一个 " port " 前的字段作为 IP，防止伪造用户名干扰解析
  awk -F '\t' '
    function ip_of(m,  a,n,i){ n=split(m,a," "); for(i=n;i>1;i--) if(a[i]=="port") return a[i-1]; return "" }
    { m=$2 }
    (m ~ /^Failed / && m !~ /^Failed [^ ]+ for invalid user /) || m ~ /^Invalid user / || m ~ /^(Connection (closed|reset)|Disconnected) (by|from) authenticating user / {
      ip=ip_of(m); if (ip ~ /^[0-9a-fA-F.:]+$/) print "F\t" ip "\t" $1 }
    m ~ /^Accepted / { ip=ip_of(m); split(m,a," "); if (ip ~ /^[0-9a-fA-F.:]+$/) print "A\t" ip "\t" $1 "\t" a[2] "\t" a[4] }
  ' "$TMP/ssh.log" > "$TMP/ev"

  ATTACK_TOTAL=$(grep -c '^F' "$TMP/ev")
  awk -F '\t' '$1=="F"{c[$2]++; l[$2]=$3} END{for(i in c) print c[i] "\t" i "\t" l[i]}' "$TMP/ev" | sort -rn > "$TMP/fail_ip"
  ATTACK_IPS=$(wc -l < "$TMP/fail_ip")

  if [ "$ATTACK_TOTAL" -ge 100 ]; then
    lvl=2; [ "$SSH_PW" = no ] && lvl=1
    IFS=$'\t' read -r n ip _ < "$TMP/fail_ip"
    add "$lvl" "$C_INTR" "SSH 正在遭受密码爆破或扫描" "最近 $DAYS 天约有 $ATTACK_TOTAL 次失败尝试，来自 $ATTACK_IPS 个 IP，最多的是 $ip（$n 次）。公网服务器普遍会遇到扫描，这不等于已被入侵。" \
      "改用密钥登录并关闭密码登录，启用 fail2ban，在安全组中只允许固定 IP 访问 SSH 端口。"
  else ok "$C_INTR" "没有发现明显的 SSH 爆破" "最近 $DAYS 天约 $ATTACK_TOTAL 次失败尝试"; fi

  # 失败多次后又登录成功的 IP
  top=0
  while IFS=$'\t' read -r ip n method user cnt last; do
    top=1
    if [ "$method" = publickey ]; then lvl=2; elif [ "$n" -ge 50 ]; then lvl=4; else lvl=3; fi
    add "$lvl" "$C_INTR" "$ip 多次失败后登录成功" "该 IP 失败 $n 次后，以用户 $user 通过 $method 登录成功 $cnt 次，最近一次 $last。" \
      "如果不是你本人或同事的 IP，按已被入侵处理：在云控制台隔离网络、保留快照、从其他电脑更换全部密码和密钥，然后重装系统并恢复数据。"
  done < <(awk -F '\t' 'NR==FNR{f[$2]=$1; next} $1=="A" && f[$2]>=20 {k=$2 "\t" f[$2] "\t" $4 "\t" $5; c[k]++; l[k]=$3} END{for(k in c) print k "\t" c[k] "\t" l[k]}' "$TMP/fail_ip" "$TMP/ev")
  [ "$top" -eq 0 ] && ok "$C_INTR" "没有发现爆破成功的迹象" "没有 IP 在失败 20 次以上后登录成功"

  {
    echo "日志来源：$LOG_SRC"
    echo
    echo "【攻击来源 IP 前 15】  次数    IP    最近一次"
    head -15 "$TMP/fail_ip" | awk -F '\t' '{printf "%8d  %-40s %s\n", $1, $2, $3}'
    echo
    echo "【被尝试最多的用户名前 10】"
    awk -F '\t' '{m=$2} m ~ /^Invalid user /{sub(/^Invalid user /,"",m); sub(/ from [^ ]+ port .*/,"",m); print m; next}
      m ~ /^Failed [^ ]+ for / && m !~ /^Failed [^ ]+ for invalid user /{sub(/^Failed [^ ]+ for /,"",m); sub(/ from [^ ]+ port .*/,"",m); print m; next}
      m ~ / authenticating user /{sub(/.* authenticating user /,"",m); sub(/ [^ ]+ port .*/,"",m); print m}' "$TMP/ssh.log" |
      sort | uniq -c | sort -rn | head -10
  } | section "SSH 攻击统计（最近 $DAYS 天）"

  {
    awk -F '\t' '$1=="A"{printf "%-20s 用户 %-14s 来源 %-28s 方式 %s\n", $3, $5, $2, $4}' "$TMP/ev" | tac | limit 50
  } > "$TMP/acc"
  [ -s "$TMP/acc" ] || echo "没有成功登录记录" > "$TMP/acc"
  section "SSH 成功登录明细（最近 $DAYS 天，按时间倒序）" < "$TMP/acc"
}

# 汇总成功登录过的 IP，写入 $TMP/logins：
# IP 次数 用户 方式 最早 最近 失败次数 是否在线（制表符分隔，最近登录的排在前面）
LOGIN_IPS=0; LOGIN_SRC="SSH 日志"; LOGIN_MAX=30
check_logins() {
  touch "$TMP/ev" "$TMP/est" "$TMP/fail_ip"
  awk -F '\t' '$1=="A"{print $2 "\t" $5 "\t" $4 "\t" $3}' "$TMP/ev" > "$TMP/ok_ip"
  if [ ! -s "$TMP/ok_ip" ] && has last; then
    # SSH 日志中没有记录时，改用系统登录记录（wtmp）；last 按时间倒序输出，用 tac 转为正序
    LOGIN_SRC="系统登录记录（last）"
    last -i -w -F -s "-${DAYS}days" 2>/dev/null |
      awk '$3 ~ /^[0-9a-fA-F]*[.:][0-9a-fA-F.:]+$/ && $3!="0.0.0.0" && $1!="reboot" {print $3 "\t" $1 "\t未知\t" $8 " " $5 " " $6 " " $7}' |
      tac > "$TMP/ok_ip"
  fi
  awk -F '\t' '
    FILENAME==ARGV[1] {fail[$2]=$1; next}
    FILENAME==ARGV[2] {if ($3 ~ /^sshd/) on[$1]=1; next}
    { ip=$1; c[ip]++; if (!(ip in first)) first[ip]=$4; last[ip]=$4; ord[ip]=FNR
      if (!u[ip,$2]++) us[ip]=us[ip] (us[ip]==""?"":",") $2
      if (!m[ip,$3]++) ms[ip]=ms[ip] (ms[ip]==""?"":",") $3 }
    END {for (ip in c) print ord[ip] "\t" ip "\t" c[ip] "\t" us[ip] "\t" ms[ip] "\t" first[ip] "\t" last[ip] "\t" fail[ip]+0 "\t" (on[ip]?1:0)}
  ' "$TMP/fail_ip" "$TMP/est" "$TMP/ok_ip" | sort -rn | cut -f2- > "$TMP/logins"
  LOGIN_IPS=$(wc -l < "$TMP/logins")
}

login_note() {   # login_note IP 失败次数 是否在线
  local n="公网"
  [[ $1 =~ ^(10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.|127\.|169\.254\.|[fF][cCdD]|[fF][eE]80|::1$) ]] && n="内网"
  [ "$3" = 1 ] && n="$n，当前在线"
  [ "$2" -gt 0 ] && n="$n，另有 $2 次失败"
  echo "$n"
}
LOGIN_HINT="请逐个确认是否为本人或同事的 IP。有不认识的 IP 时，立即更换密码和密钥，并按入侵排查。"

# 命中恶意命令特征的行。只匹配“下载后直接执行”“反弹连接”“从临时目录启动”等典型写法
BAD_CMD='(curl|wget)[^|;&]*\|[[:space:]]*(sudo[[:space:]]+)?(/bin/|/usr/bin/)?(ba|da|z)?sh([[:space:]]|$)|/dev/(tcp|udp)/[^[:space:]]+/[0-9]|base64[[:space:]]+(-d|-D|--decode)[^|]*\|[[:space:]]*(ba|da)?sh|(^|[[:space:]])(nc|ncat)[[:space:]][^#]*-e[[:space:]]|stratum\+(tcp|ssl)'
BAD_TMP='(^|[[:space:]=;&|])(/tmp|/var/tmp|/dev/shm)/[^[:space:];&|]+'

scan_bad() {   # scan_bad [tmp] 文件...   加 tmp 时，同时匹配从临时目录执行
  local re=$BAD_CMD f
  if [ "$1" = tmp ]; then re="$BAD_CMD|$BAD_TMP"; shift; fi
  for f in "$@"; do
    [ -f "$f" ] || continue
    # 去掉注释行和重定向目标（如 >/tmp/x.log），减少误报
    grep -avE '^[[:space:]]*(#|//)' "$f" 2>/dev/null | sed -E 's/[0-9&]?>+[[:space:]]*[^[:space:];|&]+//g' |
      grep -aE "$re" | head -5 | awk -v f="$f" '{print f ": " substr($0,1,200)}'
  done
}

check_persistence() {
  local cron units rc hits f
  shopt -s nullglob
  cron=(/etc/crontab /etc/cron.d/* /var/spool/cron/crontabs/* /var/spool/cron/*)
  units=(/etc/systemd/system/*.service /etc/systemd/system/*.timer /run/systemd/system/*.service
         /usr/local/lib/systemd/system/*.service /root/.config/systemd/user/*.service /home/*/.config/systemd/user/*.service)
  rc=(/etc/rc.local /etc/profile /etc/bash.bashrc /etc/profile.d/* /etc/cron.hourly/* /etc/cron.daily/* /etc/cron.weekly/* /etc/cron.monthly/*
      /etc/update-motd.d/* /root/.bashrc /root/.profile /root/.bash_profile /home/*/.bashrc /home/*/.profile /home/*/.bash_profile)
  shopt -u nullglob

  hits=$(scan_bad tmp "${cron[@]}")
  if [ -n "$hits" ]; then
    add 3 "$C_INTR" "定时任务中有可疑命令" "$hits" "确认是否为自己添加。如果不是，保留文件作为证据，删除该任务，并排查它启动的进程。"
  else ok "$C_INTR" "定时任务中没有发现典型恶意命令"; fi

  # systemd 只检查真正执行命令的行
  : > "$TMP/units"
  for f in "${units[@]}"; do
    grep -aHE '^[[:space:]]*Exec(Start|StartPre|StartPost|Reload|Stop)=' "$f" 2>/dev/null
  done > "$TMP/units"
  hits=$(grep -aE "$BAD_CMD|$BAD_TMP" "$TMP/units" | cut -c1-240 | head -10)
  if [ -n "$hits" ]; then
    add 3 "$C_INTR" "系统服务中有可疑启动命令" "$hits" "确认是否为自己添加。查看：systemctl cat 服务名；停用：systemctl disable --now 服务名"
  else ok "$C_INTR" "系统服务中没有发现典型恶意命令"; fi

  hits=$(scan_bad "${rc[@]}")
  if [ -n "$hits" ]; then
    add 3 "$C_INTR" "开机或登录脚本中有可疑命令" "$hits" "确认来源，不认识的内容请备份后删除。"
  else ok "$C_INTR" "开机和登录脚本中没有发现典型恶意命令"; fi

  if [ -s /etc/ld.so.preload ]; then
    add 3 "$C_INTR" "存在全局预加载库 /etc/ld.so.preload" "$(head -5 /etc/ld.so.preload)
该文件常被 rootkit 用来隐藏进程和文件，少数安全或监控软件也会使用。" "执行 dpkg -S 库文件路径 查看来源；没有归属且不认识时，按已被入侵处理。"
  else ok "$C_INTR" "没有全局预加载库"; fi

  {
    echo "【定时任务】"
    for f in "${cron[@]}"; do
      [ -f "$f" ] && grep -avE '^[[:space:]]*(#|$|[A-Z_]+=)' "$f" 2>/dev/null | awk -v f="$f" '{print f ": " $0}'
    done | limit 50
    echo
    echo "【最近 30 天新增或修改的系统服务文件】"
    find /etc/systemd/system /usr/local/lib/systemd/system -type f \( -name '*.service' -o -name '*.timer' \) -mtime -30 -printf '%TY-%Tm-%Td %TH:%TM  %p\n' 2>/dev/null | sort -r | limit 30
  } | section "定时任务与自启动服务"
}

check_processes() {
  local d pid exe arg0 tmp_hits="" fake="" stale=0 hits
  for d in /proc/[0-9]*; do
    pid=${d#/proc/}
    exe=$(readlink "$d/exe" 2>/dev/null) || continue
    [ -n "$exe" ] || continue
    arg0=""; IFS= read -r -d '' arg0 2>/dev/null < "$d/cmdline"
    case "$exe" in
      *memfd:runc_cloned*) ;;
      /tmp/*|/var/tmp/*|/dev/shm/*|/memfd:*|/run/user/*) tmp_hits="${tmp_hits}PID $pid：$exe
" ;;
      *' (deleted)') stale=$((stale + 1)) ;;
    esac
    [[ $arg0 =~ ^\[(kworker|kthreadd|ksoftirqd|kswapd|migration|rcu_|watchdog|khugepaged|kdevtmpfs) ]] && fake="${fake}PID $pid 伪装为 $arg0，实际程序：$exe
"
  done
  if [ -n "$tmp_hits" ]; then
    add 3 "$C_INTR" "有进程从临时目录或内存中运行" "$(limit 10 <<<"${tmp_hits%$'\n'}")" "查看进程：ls -l /proc/PID/exe；ps -fp PID。编译、安装程序和少数正常软件也会这样运行，不认识的进程按入侵排查。"
  else ok "$C_INTR" "没有进程从临时目录运行"; fi
  if [ -n "$fake" ]; then
    add 4 "$C_INTR" "有进程伪装成内核线程" "$(limit 10 <<<"${fake%$'\n'}")" "正常程序不会这样命名，按已被入侵处理：先隔离网络并保留快照，再排查。"
  else ok "$C_INTR" "没有伪装成内核线程的进程"; fi
  [ "$stale" -gt 0 ] && add 1 "$C_VULN" "有 $stale 个进程仍在使用旧版本程序" "程序文件已被更新或删除，但进程没有重启。" "重启相关服务，或择机重启服务器。可用 needrestart 查看清单。"

  if has ps; then
    ps -eo pid,user:16,pcpu,pmem,args --sort=-pcpu > "$TMP/ps" 2>/dev/null
    # 按程序名匹配；矿池参数则排除 shell、grep、编辑器等只是“提到”关键词的进程
    hits=$(awk 'NR>1 { n=$5; sub(/.*\//,"",n); n=tolower(n); a=tolower($0)
      if (n ~ /^(xmrig|xmr-stak|minerd|cpuminer|ccminer|kinsing|kdevtmpfsi|ddgs|watchbog|sysrv|perfctl|nbminer|t-rex)/ ||
          (a ~ /stratum\+(tcp|ssl)|--donate-level|--algo[= ]*randomx/ && n !~ /^(-?(ba|da|z)?sh|[a-z]*grep|sudo|vim?|nano|less|awk|sed|python[0-9.]*)$/)) print substr($0,1,200) }' "$TMP/ps" | head -10)
    if [ -n "$hits" ]; then
      add 4 "$C_INTR" "发现疑似挖矿或木马进程" "$hits" "不是自己部署的程序时，按已被入侵处理。只结束进程通常不够，定时任务或系统服务会再次启动它。"
    else ok "$C_INTR" "没有发现已知挖矿或木马进程名"; fi
    head -11 "$TMP/ps" | cut -c1-160 | section "CPU 占用最高的 10 个进程"
  fi
  hits=$(awk '{print $1}' /proc/modules 2>/dev/null | grep -iE '^(diamorphine|reptile|suterusu|adore|kbeast|enyelkm|puma|singularity)' | tr '\n' ' ')
  [ -n "$hits" ] && add 4 "$C_INTR" "加载了已知 rootkit 内核模块" "$hits" "系统不再可信，请隔离并重装。"
}

check_connections() {
  local syn hits many
  has ss || return
  syn=$(ss -H -tn state syn-recv 2>/dev/null | wc -l)
  [ "$syn" -gt 200 ] && add 3 "$C_INTR" "可能正在遭受 SYN 洪水攻击" "当前有 $syn 个半开连接。" "确认 net.ipv4.tcp_syncookies=1，并联系云厂商开启 DDoS 防护。"

  ss -H -tnp state established 2>/dev/null | awk '
    { peer=$4; port=peer; sub(/.*:/,"",port); ip=substr(peer,1,length(peer)-length(port)-1); gsub(/[][]/,"",ip); sub(/^::ffff:/,"",ip)
      proc="-"; if (match($0, /users:\(\("[^"]*"/)) proc=substr($0,RSTART+9,RLENGTH-10)
      if (ip !~ /^127\./ && ip!="::1") print ip "\t" port "\t" proc }' > "$TMP/est"
  many=$(cut -f1 "$TMP/est" | sort | uniq -c | sort -rn | awk '$1>=200{print $2 "（" $1 " 个连接）"}' | head -5)
  [ -n "$many" ] && add 2 "$C_INTR" "单个 IP 的连接数异常" "$many" "如果不是负载均衡、CDN 或自己的服务器，请用防火墙限制该 IP。"

  hits=$(awk -F '\t' '$2 ~ /^(3333|3334|4444|5555|7777|14433|14444|45560|45700)$/ {print $3 " → " $1 ":" $2}' "$TMP/est" | sort -u | head -10)
  if [ -n "$hits" ]; then
    add 2 "$C_INTR" "有连接指向矿池或后门常用端口" "$hits" "确认进程用途。这些端口也可能被正常服务使用。"
  else ok "$C_INTR" "没有连接指向矿池常用端口"; fi
  sort "$TMP/est" | uniq -c | sort -rn | awk '{printf "%5d 个  %s:%s  %s\n", $1, $2, $3, $4}' | limit 30 > "$TMP/est.txt"
  [ -s "$TMP/est.txt" ] || echo "没有外部连接" > "$TMP/est.txt"
  section "当前外部连接（数量 对端地址 本机进程）" < "$TMP/est.txt"
}

owned() {   # 文件是否属于某个软件包；兼容 /bin 合并到 /usr/bin 的路径差异
  case "$PKG" in
    apt) dpkg-query -S "$1" >/dev/null 2>&1 || dpkg-query -S "${1#/usr}" >/dev/null 2>&1 || dpkg-query -S "/usr$1" >/dev/null 2>&1 ;;
    dnf|yum) rpm -qf "$1" >/dev/null 2>&1 ;;
    *) return 0 ;;
  esac
}

check_files() {
  local f bad="" hits pkgs p
  # 1) 核心程序校验
  if [ "$PKG" = apt ]; then
    pkgs=$(for p in bash coreutils coreutils-from-uutils rust-coreutils gnu-coreutils procps iproute2 net-tools openssh-server openssh-client login passwd sudo sudo-rs libpam-modules libpam0g libpam0t64 util-linux findutils grep systemd cron lsof curl wget; do
      dpkg-query -W -f='${db:Status-Abbrev} ${binary:Package}\n' "$p" 2>/dev/null | awk '$1=="ii"{print $2}'; done)
    # shellcheck disable=SC2086
    hits=$(timeout 120 dpkg -V $pkgs 2>/dev/null | awk 'substr($1,3,1)=="5" && $2!="c"{print $NF}')
  elif [ "$PKG" != none ]; then
    hits=$(timeout 120 rpm -V bash coreutils procps-ng iproute openssh-server sudo pam util-linux systemd 2>/dev/null | awk 'substr($1,3,1)=="5" && $2!="c"{print $NF}')
  fi
  if [ "$PKG" = none ]; then skip "$C_INTR" "核心程序完整性" "无法识别软件包管理器。"
  elif [ -n "$hits" ]; then
    add 4 "$C_INTR" "系统核心程序被修改" "$(limit 15 <<<"$hits")" "文件内容与软件包记录不一致。如果不是自己替换的，按已被入侵处理。"
  else ok "$C_INTR" "系统核心程序校验通过" "ls、ps、ss、sshd、sudo 等与软件包记录一致"; fi

  # 2) 不属于任何软件包的 SUID 程序
  while IFS= read -r f; do owned "$f" || bad="$bad$f
"; done < <(timeout 120 find / -xdev \( -path /proc -o -path /sys -o -path /snap -o -path /var/lib/docker -o -path /var/lib/containerd -o -path /var/lib/containers -o -path /var/lib/lxc -o -path /var/lib/snapd \) -prune -o -type f -perm -4000 -print 2>/dev/null)
  if [ -n "$bad" ]; then
    add 3 "$C_INTR" "发现来源不明的 SUID 程序" "$(limit 15 <<<"${bad%$'\n'}")
任何用户运行这些程序都会获得文件所有者（通常是 root）的权限。" "确认来源。不需要时执行：chmod u-s 文件路径"
  else ok "$C_INTR" "没有来源不明的 SUID 程序"; fi

  # 3) 临时目录中的可执行文件
  hits=$(find /tmp /var/tmp /dev/shm -xdev -path "$TMP" -prune -o -type f -perm /111 -printf '%TY-%Tm-%Td %u %p\n' 2>/dev/null | limit 10)
  if [ -n "$hits" ]; then
    add 2 "$C_INTR" "临时目录中有可执行文件" "$hits" "确认是否为自己或安装程序留下的，不需要的请删除。"
  else ok "$C_INTR" "临时目录中没有可执行文件"; fi

  if [ -L /root/.bash_history ] && [ "$(readlink /root/.bash_history)" = /dev/null ]; then
    add 3 "$C_INTR" "root 的命令历史被指向 /dev/null" "这是攻击者隐藏操作记录的常见做法，也可能是管理员有意设置。" "如果不是自己设置的，按已被入侵排查。"
  fi
}

check_webshell() {
  local d dirs=() hits up
  for d in /var/www /usr/share/nginx/html /www/wwwroot /home/wwwroot /srv/www /data/wwwroot "${WEB_DIRS[@]+"${WEB_DIRS[@]}"}"; do
    [ -d "$d" ] && dirs+=("$d")
  done
  if [ "${#dirs[@]}" -eq 0 ]; then
    skip "$C_INTR" "网站木马扫描" "没有找到常见网站目录。可用 --web-dir 指定。"; return
  fi
  hits=$(timeout 180 grep -rlaE --include='*.php' --include='*.phtml' --include='*.php[3457]' --include='*.inc' \
    '(eval|assert)[[:space:]]*\([[:space:]]*(@?\$_(POST|GET|REQUEST|COOKIE)|(base64_decode|gzinflate|gzuncompress|str_rot13)[[:space:]]*\()|(system|exec|shell_exec|passthru|popen|proc_open)[[:space:]]*\([[:space:]]*@?\$_(POST|GET|REQUEST|COOKIE)' \
    "${dirs[@]}" 2>/dev/null | limit 20)
  up=$(timeout 60 find "${dirs[@]}" -type f \( -path '*/uploads/*' -o -path '*/upload/*' -o -path '*/storage/app/*' \) \( -name '*.php' -o -name '*.phtml' \) -size +0 2>/dev/null | grep -v '/index\.php$' | limit 20)
  if [ -n "$hits" ]; then
    add 4 "$C_INTR" "发现疑似网站木马（webshell）" "$hits" "核对文件内容和修改时间。确认是木马后，保留样本、删除文件、更换数据库和后台密码，并修复上传漏洞。"
  fi
  if [ -n "$up" ]; then
    add 3 "$C_INTR" "上传目录中有 PHP 文件" "$up" "上传目录通常不应有 PHP 文件。核对内容，并在 Nginx/Apache 中禁止该目录执行 PHP。"
  fi
  [ -z "$hits$up" ] && ok "$C_INTR" "网站目录没有发现典型木马" "已扫描：${dirs[*]}"
}

# ───────────────────────── 5. 账户与系统加固 ─────────────────────────

check_accounts() {
  local v
  v=$(awk -F: '$3==0 && $1!="root"{printf "%s ", $1}' /etc/passwd)
  if [ -n "$v" ]; then
    add 4 "$C_SYS" "除 root 外还有 UID 为 0 的账户" "$v 拥有与 root 相同的权限，是常见的后门手段。" "不是自己创建的，按已被入侵处理。"
  else ok "$C_SYS" "只有 root 的 UID 为 0"; fi

  v=$(awk -F: '$2==""{printf "%s ", $1}' /etc/shadow 2>/dev/null)
  if [ -n "$v" ]; then
    add 4 "$C_SYS" "存在空密码账户" "$v" "设置密码：passwd 用户名；或锁定账户：passwd -l 用户名"
  else ok "$C_SYS" "没有空密码账户"; fi
  v=$(awk -F: '$2 ~ /^\$1\$/{printf "%s ", $1}' /etc/shadow 2>/dev/null)
  [ -n "$v" ] && add 2 "$C_SYS" "账户密码使用过时的 MD5 加密" "$v" "重新设置密码即可使用新算法：passwd 用户名"

  v=$(grep -rhsE '^[^#]*NOPASSWD:[[:space:]]*ALL' /etc/sudoers /etc/sudoers.d/ | sort -u)
  [ -n "$v" ] && add 1 "$C_SYS" "有账户可以免密码使用 sudo" "$v
云厂商镜像的默认用户通常如此配置。" "只用密钥登录时风险较低；不需要时改为要求输入密码。"

  local shadow_perm; shadow_perm=$(stat -c %a /etc/shadow 2>/dev/null)
  if [ -n "$shadow_perm" ] && (( 8#$shadow_perm & 8#007 )); then
    add 4 "$C_SYS" "/etc/shadow 可被普通用户访问" "当前权限 $shadow_perm。" "chown root:shadow /etc/shadow && chmod 640 /etc/shadow"
  fi
  v=$(find /etc -xdev -type f -perm -0002 2>/dev/null | limit 10)
  if [ -n "$v" ]; then
    add 3 "$C_SYS" "/etc 中有任何人都能修改的文件" "$v" "chmod o-w 文件路径"
  else ok "$C_SYS" "/etc 中没有全局可写文件"; fi

  {
    echo "【可以登录的账户】"
    awk -F: 'NR==FNR{p[$1]=($2 ~ /^[!*]/)?"密码已锁定":(($2=="")?"空密码":"有密码"); next}
      $7 !~ /(nologin|false|sync|shutdown|halt)$/ {printf "%-16s UID=%-6s %-24s %s\n", $1, $3, $7, p[$1]}' /etc/shadow /etc/passwd
    echo
    echo "【管理员组成员】"
    getent group sudo wheel admin docker lxd 2>/dev/null | awk -F: '$4!=""{print $1 ": " $4}'
    echo "（docker 和 lxd 组成员等同于拥有 root 权限）"
    if has last; then
      echo
      echo "【最近 15 次登录】"
      last -w -n 15 2>/dev/null | sed '/^$/d'
    elif has wtmpdb; then
      echo
      echo "【最近 15 次登录】"
      wtmpdb last -n 15 2>/dev/null | sed '/^$/d'
    fi
  } | section "账户与登录记录"
}

check_sysctl() {
  local v
  v=$(cat /proc/sys/net/ipv4/tcp_syncookies 2>/dev/null)
  if [ "$v" = 0 ]; then add 2 "$C_SYS" "未开启 SYN Cookie" "服务器更容易被 SYN 洪水攻击拖垮。" "echo 'net.ipv4.tcp_syncookies=1' > /etc/sysctl.d/60-security.conf && sysctl --system"
  elif [ -n "$v" ]; then ok "$C_SYS" "已开启 SYN Cookie"; fi
  v=$(cat /proc/sys/kernel/randomize_va_space 2>/dev/null)
  if [ -n "$v" ] && [ "$v" != 2 ]; then add 2 "$C_SYS" "内存地址随机化没有完全开启" "kernel.randomize_va_space=$v，漏洞更容易被利用。" "echo 'kernel.randomize_va_space=2' > /etc/sysctl.d/61-aslr.conf && sysctl --system"
  elif [ -n "$v" ]; then ok "$C_SYS" "已开启内存地址随机化"; fi
}

# ───────────────────────── 生成报告 ─────────────────────────

cat_level() {   # 分类中的最高等级
  local l
  for l in 4 3 2 1; do [ "$(count_level $l "$1")" -gt 0 ] && { echo $l; return; }; done
  [ "$(count_level 0 "$1")" -gt 0 ] && echo 0 || echo 9
}

summarize() {
  N4=$(count_level 4); N3=$(count_level 3); N2=$(count_level 2); N1=$(count_level 1); N0=$(count_level 0); N9=$(count_level 9)
  if   [ "$N4" -gt 0 ]; then OVERALL=4; OVERALL_TEXT="存在严重问题，请立即处理"
  elif [ "$N3" -gt 0 ]; then OVERALL=3; OVERALL_TEXT="存在高危问题，建议今天处理"
  elif [ "$N2" -gt 0 ]; then OVERALL=2; OVERALL_TEXT="存在中危问题，建议尽快处理"
  elif [ "$N1" -gt 0 ]; then OVERALL=1; OVERALL_TEXT="整体良好，有少量可以改进的地方"
  else OVERALL=0; OVERALL_TEXT="没有发现安全问题"; fi

  if ! has sshd; then Q_ATTACK="未安装 SSH 服务端，没有登录攻击数据"
  elif [ "$LOG_OK" -eq 0 ]; then Q_ATTACK="无法判断：没有找到 SSH 日志"
  elif [ "$ATTACK_TOTAL" -ge 100 ]; then Q_ATTACK="有。最近 $DAYS 天 SSH 约有 $ATTACK_TOTAL 次失败尝试，来自 $ATTACK_IPS 个 IP"
  else Q_ATTACK="不明显。最近 $DAYS 天 SSH 约有 $ATTACK_TOTAL 次失败尝试"; fi

  local c; c=$(( $(count_level 4 "$C_INTR") ))
  if   [ "$c" -gt 0 ]; then Q_HACKED="高度可疑：发现 $c 项严重入侵迹象，请立即核实"
  elif [ "$(count_level 3 "$C_INTR")" -gt 0 ]; then Q_HACKED="有可疑迹象：发现 $(count_level 3 "$C_INTR") 项，需要人工确认"
  else Q_HACKED="没有发现明显的入侵迹象"; fi
}

NOTE="本报告基于自动检查，不能保证发现所有问题。如果攻击者已取得 root 权限，系统命令和日志都可能被篡改，此时应从外部（快照、救援模式）排查。脚本看不到云厂商安全组，端口是否真正暴露请从外网另行验证。"

write_txt() {
  local l i n=0 c ip cnt users methods first last fails online
  echo "════════════════════════════════════════════════════════════"
  echo "                    服务器安全检查报告"
  echo "════════════════════════════════════════════════════════════"
  echo "主机：$HOST"
  echo "系统：$OS_NAME（内核 $KERNEL）"
  echo "地址：${IPS:-未获取到}"
  echo "运行：$UPTIME"
  echo "时间：$NOW"
  echo
  echo "【结论】$OVERALL_TEXT"
  echo "  严重 $N4   高危 $N3   中危 $N2   低危 $N1   通过 $N0   未检查 $N9"
  echo
  echo "  是否遭到攻击：$Q_ATTACK"
  echo "  是否已被入侵：$Q_HACKED"
  echo
  for c in "${CATS[@]}"; do l=$(cat_level "$c"); echo "  [${LEVEL_NAME[$l]}] $c"; done
  echo
  echo "──────────── 最近成功登录的 IP（$DAYS 天内，共 $LOGIN_IPS 个）────────────"
  echo
  if [ "$LOGIN_IPS" -eq 0 ]; then echo "  没有找到成功登录记录。"
  else
    while IFS=$'\t' read -r ip cnt users methods first last fails online; do
      echo "  $ip（$(login_note "$ip" "$fails" "$online")）"
      echo "      最近登录：$last   最早：$first   共 $cnt 次"
      echo "      用户：$users   方式：$methods"
    done < <(head -n "$LOGIN_MAX" "$TMP/logins")
    [ "$LOGIN_IPS" -gt "$LOGIN_MAX" ] && echo "  ……仅显示最近的 $LOGIN_MAX 个 IP"
    echo
    echo "  数据来源：$LOGIN_SRC。$LOGIN_HINT"
  fi
  echo
  echo "──────────────────── 需要处理的问题 ────────────────────"
  for l in 4 3 2 1; do
    for i in "${!F_LEVEL[@]}"; do
      [ "${F_LEVEL[$i]}" = "$l" ] || continue
      n=$((n + 1))
      echo
      echo "$n. [${LEVEL_NAME[$l]}] ${F_TITLE[$i]}（${F_CAT[$i]}）"
      [ -n "${F_DETAIL[$i]}" ] && { echo "   现象："; sed 's/^/     /' <<<"${F_DETAIL[$i]}"; }
      [ -n "${F_FIX[$i]}" ]    && { echo "   建议："; sed 's/^/     /' <<<"${F_FIX[$i]}"; }
    done
  done
  [ "$n" -eq 0 ] && { echo; echo "没有需要处理的问题。"; }
  echo
  echo "──────────────────── 已通过的检查 ────────────────────"
  for i in "${!F_LEVEL[@]}"; do [ "${F_LEVEL[$i]}" = 0 ] && echo "  ✓ ${F_TITLE[$i]}${F_DETAIL[$i]:+：${F_DETAIL[$i]}}"; done
  if [ "$N9" -gt 0 ]; then
    echo
    echo "──────────────────── 未检查的项目 ────────────────────"
    for i in "${!F_LEVEL[@]}"; do [ "${F_LEVEL[$i]}" = 9 ] && echo "  - ${F_TITLE[$i]}：${F_DETAIL[$i]}"; done
  fi
  echo
  echo "说明：$NOTE"
  echo "漏洞规则日期：$RULES_DATE；脚本版本：$VERSION（$VERSION_DATE）"
}

write_details() {
  local i
  for i in "${!S_TITLE[@]}"; do
    echo
    echo "════ 详细数据：${S_TITLE[$i]} ════"
    printf '%s\n' "${S_BODY[$i]}"
  done
}

h() { printf '%s' "$1" | esc; }

write_html() {
  local l i c ip cnt users methods first last fails online
  cat <<'EOF'
<!DOCTYPE html>
<html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex"><title>服务器安全检查报告</title><style>
:root{--ink:#1d2730;--sub:#5b6873;--line:#dde3e8;--bg:#f4f6f8;--crit:#a3123a;--high:#c2410c;--mid:#8a6100;--low:#2b62a8;--ok:#1f7a4d;--skip:#66727d}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.7 "PingFang SC","Microsoft YaHei","Noto Sans CJK SC",system-ui,sans-serif}
main{max-width:980px;margin:0 auto;padding:32px 20px 64px}h1{font-size:26px;margin:0 0 4px}h2{font-size:19px;margin:36px 0 12px}
.meta{color:var(--sub);font-size:14px;overflow-wrap:anywhere}.box{background:#fff;border:1px solid var(--line);border-radius:8px;padding:18px 20px;margin-top:14px}
.verdict{font-size:21px;font-weight:700;margin-bottom:10px}.crit{--c:var(--crit)}.high{--c:var(--high)}.mid{--c:var(--mid)}.low{--c:var(--low)}.ok{--c:var(--ok)}.skip{--c:var(--skip)}
.verdict,.num b{color:var(--c)}.nums{display:flex;flex-wrap:wrap;gap:8px 26px;margin-bottom:12px}.num b{font-size:22px;margin-right:5px}
dl{display:grid;grid-template-columns:max-content 1fr;gap:6px 16px;margin:0}dt{color:var(--sub)}dd{margin:0;font-weight:600}
.tag{display:inline-block;background:var(--c);color:#fff;border-radius:4px;padding:0 8px;font-size:13px;line-height:22px;white-space:nowrap}
table{width:100%;border-collapse:collapse}td{padding:8px 0;border-top:1px solid var(--line)}tr:first-child td{border-top:0}td:last-child{text-align:right}
.scroll{overflow-x:auto}.login th{text-align:left;color:var(--sub);font-size:13px;font-weight:400;padding-bottom:6px}.login th,.login td{padding-right:16px;white-space:nowrap}.login td:last-child{text-align:left}
.item h3{font-size:16px;margin:0 0 8px;overflow-wrap:anywhere}.item h3 .tag{margin-right:8px}.item small{color:var(--sub);font-weight:400;margin-left:6px}
.item p{margin:8px 0 0;white-space:pre-wrap;overflow-wrap:anywhere}.item p b{display:block;color:var(--sub);font-size:13px}
ul{margin:0;padding-left:20px}li{overflow-wrap:anywhere}li span{color:var(--sub)}
details{background:#fff;border:1px solid var(--line);border-radius:8px;margin-top:10px}summary{cursor:pointer;padding:11px 18px;font-weight:600}
pre{margin:0;padding:14px 18px;border-top:1px solid var(--line);overflow-x:auto;font:13px/1.6 ui-monospace,Consolas,Menlo,monospace}
@media(max-width:560px){dl{grid-template-columns:1fr;gap:0}dd{margin-bottom:8px}}@media print{body{background:#fff}.box{break-inside:avoid}}
</style></head><body><main>
<h1>服务器安全检查报告</h1>
EOF
  echo "<div class=\"meta\">$(h "$HOST") · $(h "$OS_NAME") · 内核 $(h "$KERNEL") · 已运行 $UPTIME<br>IP：$(h "${IPS:-未获取到}")<br>检查时间：$(h "$NOW")</div>"
  echo "<div class=\"box\"><div class=\"verdict ${LEVEL_CLASS[$OVERALL]}\">$OVERALL_TEXT</div><div class=\"nums\">"
  for l in 4 3 2 1 0 9; do echo "<span class=\"num ${LEVEL_CLASS[$l]}\"><b>$(count_level $l)</b>${LEVEL_NAME[$l]}</span>"; done
  echo "</div><dl><dt>是否遭到攻击</dt><dd>$(h "$Q_ATTACK")</dd><dt>是否已被入侵</dt><dd>$(h "$Q_HACKED")</dd></dl></div>"
  echo "<div class=\"box\"><table>"
  for c in "${CATS[@]}"; do l=$(cat_level "$c"); echo "<tr><td>$c</td><td><span class=\"tag ${LEVEL_CLASS[$l]}\">${LEVEL_NAME[$l]}</span></td></tr>"; done
  echo "</table></div><h2>最近成功登录的 IP（$DAYS 天内，共 $LOGIN_IPS 个）</h2>"
  if [ "$LOGIN_IPS" -eq 0 ]; then echo "<div class=\"box\">没有找到成功登录记录。</div>"
  else
    echo "<div class=\"box scroll\"><table class=\"login\"><tr><th>IP</th><th>最近登录</th><th>次数</th><th>用户</th><th>方式</th><th>备注</th></tr>"
    while IFS=$'\t' read -r ip cnt users methods first last fails online; do
      echo "<tr><td><b>$(h "$ip")</b></td><td>$(h "$last")</td><td>$cnt</td><td>$(h "$users")</td><td>$(h "$methods")</td><td>$(login_note "$ip" "$fails" "$online")</td></tr>"
    done < <(head -n "$LOGIN_MAX" "$TMP/logins")
    echo "</table></div><p class=\"meta\">"
    [ "$LOGIN_IPS" -gt "$LOGIN_MAX" ] && echo "仅显示最近的 $LOGIN_MAX 个 IP。"
    echo "数据来源：$LOGIN_SRC。$LOGIN_HINT</p>"
  fi
  echo "<h2>需要处理的问题</h2>"
  [ $((N4 + N3 + N2 + N1)) -eq 0 ] && echo "<div class=\"box\">没有需要处理的问题。</div>"
  for l in 4 3 2 1; do
    for i in "${!F_LEVEL[@]}"; do
      [ "${F_LEVEL[$i]}" = "$l" ] || continue
      echo "<div class=\"box item\"><h3><span class=\"tag ${LEVEL_CLASS[$l]}\">${LEVEL_NAME[$l]}</span>$(h "${F_TITLE[$i]}")<small>${F_CAT[$i]}</small></h3>"
      [ -n "${F_DETAIL[$i]}" ] && echo "<p><b>现象</b>$(h "${F_DETAIL[$i]}")</p>"
      [ -n "${F_FIX[$i]}" ] && echo "<p><b>建议</b>$(h "${F_FIX[$i]}")</p>"
      echo "</div>"
    done
  done
  echo "<h2>已通过的检查</h2><div class=\"box\"><ul>"
  for i in "${!F_LEVEL[@]}"; do [ "${F_LEVEL[$i]}" = 0 ] && echo "<li>$(h "${F_TITLE[$i]}") <span>$(h "${F_DETAIL[$i]}")</span></li>"; done
  echo "</ul></div>"
  if [ "$N9" -gt 0 ]; then
    echo "<h2>未检查的项目</h2><div class=\"box\"><ul>"
    for i in "${!F_LEVEL[@]}"; do [ "${F_LEVEL[$i]}" = 9 ] && echo "<li>$(h "${F_TITLE[$i]}") <span>$(h "${F_DETAIL[$i]}")</span></li>"; done
    echo "</ul></div>"
  fi
  echo "<h2>详细数据</h2>"
  for i in "${!S_TITLE[@]}"; do echo "<details><summary>$(h "${S_TITLE[$i]}")</summary><pre>$(h "${S_BODY[$i]}")</pre></details>"; done
  echo "<h2>说明</h2><div class=\"meta\">$NOTE<br>漏洞规则日期：$RULES_DATE；脚本版本：$VERSION（$VERSION_DATE）</div></main></body></html>"
}

colorize() {
  if [ -t 1 ]; then
    sed -e $'s/\\[严重\\]/\033[1;41;97m[严重]\033[0m/' -e $'s/\\[高危\\]/\033[1;31m[高危]\033[0m/' -e $'s/\\[中危\\]/\033[1;33m[中危]\033[0m/' \
        -e $'s/\\[低危\\]/\033[1;36m[低危]\033[0m/' -e $'s/\\[通过\\]/\033[32m[通过]\033[0m/' -e $'s/✓/\033[32m✓\033[0m/'
  else cat; fi
}

# ───────────────────────── 主流程 ─────────────────────────

# 放在函数中、最后一行才调用：下载中断时不会执行到一半；
# 标准输入改为 /dev/null：通过管道执行时，子命令不会误读脚本内容
main() {
[ "$QUIET" -eq 1 ] || echo "服务器安全检查 v$VERSION（$VERSION_DATE）开始：$HOST（$OS_NAME）" >&2
step "检查 SSH 登录安全";       check_ssh_config; check_bruteforce_guard; check_ssh_keys
step "检查端口与防火墙";        check_firewall; check_ports
step "检查系统漏洞与补丁";      check_eol
case "$PKG" in
  apt) check_updates_apt ;;
  dnf|yum) check_updates_rpm ;;
  *) skip "$C_VULN" "安全更新检查" "无法识别软件包管理器。" ;;
esac
check_known_cve; check_kernel
step "分析最近 $DAYS 天的登录日志"; check_ssh_attack
step "检查入侵痕迹";            check_persistence; check_processes; check_connections; check_logins; check_files; check_webshell
step "检查账户与系统加固";      check_accounts; check_sysctl
step "生成报告"

summarize
BASE="$OUT_DIR/security-report-$(printf '%s' "$HOST" | tr -c 'A-Za-z0-9._-' '_')-$(date +%Y%m%d-%H%M%S)"
write_txt > "$TMP/summary.txt"
{ cat "$TMP/summary.txt"; write_details; } > "$BASE.txt" && write_html > "$BASE.html" || die "报告写入失败：$OUT_DIR"

if [ "$QUIET" -eq 1 ]; then
  echo "结论：$OVERALL_TEXT（严重 $N4，高危 $N3，中危 $N2，低危 $N1）"
  echo "是否遭到攻击：$Q_ATTACK"
  echo "是否已被入侵：$Q_HACKED"
  echo "最近成功登录的 IP：$LOGIN_IPS 个$([ "$LOGIN_IPS" -gt 0 ] && printf '（%s）' "$(head -5 "$TMP/logins" | cut -f1 | paste -sd ' ')")"
else
  echo; colorize < "$TMP/summary.txt"
fi
echo
echo "HTML 报告：$BASE.html"
echo "文本报告：$BASE.txt"
echo "报告包含服务器敏感信息，请勿公开分享。"

[ "$OVERALL" -ge 3 ] && exit 2
[ "$OVERALL" -eq 2 ] && exit 1
exit 0
}

main </dev/null
