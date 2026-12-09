[English](./README.md) | **简体中文**

# Linus SSH SafeSwitch v1.0.3

面向 Linux VPS 的偏执级（Paranoid-grade）安全换端口工具：通过**双端口验证 + 断电/超时自动回滚 + 主机防火墙适配 + Fail2ban 引导配置**，降低远程修改 SSH 端口时的失联风险，并尽量不污染原有配置结构。

仓库地址：<https://github.com/Ravexium/linus-ssh-safeswitch>

## 核心特性

- **双端口平滑过渡**：新旧端口同时监听；另开终端实测登录成功并输入大写 `YES` 后，才关闭旧端口并落盘最终配置。
- **取消与回滚可见**：确认时输入其他任何内容（包括小写 `yes`）都视为取消；取消、超时或会话中断时自动回滚，终端会打印「正在回滚」与「回滚完成/失败」，详细过程写入日志。
- **10 分钟 / 断电自动回滚**：内置防竞态互斥锁与自包含看门狗；超时未确认、会话中断或意外重启时，自动还原 SSH 配置与本工具写入的防火墙规则。
- **开机自愈（仅限测试窗口期）**：双端口测试期间（输入 `YES` 之前），脚本会注册 `linus-ssh-rollback.service` 并设为开机启动；无 systemd 时降级为 crontab `@reboot`（降级路径未实测）。输入 `YES` 确认成功后，该服务或记录会被立即注销并删除。若测试期间失联，可在云控制台重启机器，开机后将自动回到旧端口并清理新端口配置及本工具写入的防火墙规则。
- **全架构与防火墙适配**：面向 Debian / Ubuntu 等主流发行版，设计上支持 `sshd_config.d` 与 `ssh.socket` 双层架构（`ssh.socket` 路径未实测），并联动 SELinux、UFW、firewalld、nftables 与 iptables（IPv4+IPv6）。
- **Fail2ban 引导联防（半自动）**：换端成功后生成适配本机新端口与 banaction 的一键配置命令块（可复制粘贴执行），并自动校验 action、端口、开机自启与日志匹配。脚本**不会**在后台静默改写 Fail2ban，需你确认后执行。

## 快速使用

需以 `root` 身份运行。一键下载并启动换端（首次运行会自动安装至 `/root/linus-ssh-safeswitch.sh`）：

```bash
curl -fsSL [https://raw.githubusercontent.com/Ravexium/linus-ssh-safeswitch/main/linus-ssh-safeswitch-v1.0.3.sh](https://raw.githubusercontent.com/Ravexium/linus-ssh-safeswitch/main/linus-ssh-safeswitch-v1.0.3.sh) -o /tmp/linus-ssh-safeswitch-v1.0.3.sh && bash /tmp/linus-ssh-safeswitch-v1.0.3.sh
```

建议先核对校验和（以仓库发布说明或你本地记录的 SHA256 为准）后再执行。

请勿使用 `curl ... | bash`，也不要把脚本源码直接粘贴进已登录的终端再手动调用函数：这类运行方式下脚本不是普通文件，**不会**自动安装到 `/root/linus-ssh-safeswitch.sh`，脚本会明确提示。

### 常用命令

- 日常交互切换：`bash /root/linus-ssh-safeswitch.sh`
- 快捷传参切换：`bash /root/linus-ssh-safeswitch.sh <新端口号>`
- 强制覆盖更新：`bash /tmp/linus-ssh-safeswitch-v1.0.3.sh --install`（它会继续进入换端流程；若仅需更新脚本，看到更新完成提示后按 `Ctrl+C` 退出即可）
- 帮助与版本：`bash /root/linus-ssh-safeswitch.sh -h | --help | -v | --version`

## 确认规则

- **带端口参数**（快捷传参）：只需在双端口监听完成后的「确认新端口可登录？」处输入一次大写 `YES`。
- **交互模式**（不带参数）：需输入两次大写 `YES`，第一次在任何改动之前，第二次在双端口监听完成之后。
- 第一次输入非 `YES`：提示已取消，未做任何修改。
- 第二次输入非 `YES`：提示视为取消，随后自动回滚并打印回滚结果。

## 注意事项

- **务必在云侧放行新端口**：本脚本只处理机内防火墙，云厂商侧的安全组或网络访问控制列表（ACL）必须人工操作。双端口就绪后，先到云控制台放行**新端口** TCP 入站，再另开终端测试登录；**不要关闭**当前仍连着的原会话窗口。待确认成功后，再按需收紧或删除对旧端口（如 22）的放行。若安全组本身为全放行，则无需额外操作。
- **单端口前提**：仅接管「单一 SSH 监听端口」环境；若配置中存在多个 `Port` 或 `sshd -T` 显示多端口，脚本会主动阻断并提示先清理冲突。
- **Fail2ban 为可选跟进**：换端成功后的提示块外层带有 `{ ... }` 防截断保护；整段粘贴后若光标停在末尾 `}` 处，按一次 **Enter** 即可执行。
- **Fail2ban 的持久化分两层**：配置写入磁盘（`/etc/fail2ban/jail.d/sshd.local`）且服务随系统开机自启；但防火墙封禁表或规则由 Fail2ban 在首次触发封禁时才动态创建（nftables、UFW、firewalld 等均如此），刚配置完成或刚重启后查不到封禁规则并不代表配置未生效。
- **nftables 放行与封禁相互独立**：与自带固定默认链的 UFW、firewalld、iptables 不同，部分系统（如默认使用 `iptables-nft` 的 Debian 12）并未预先创建 `inet filter input` 链。脚本仅在本机已存在 `inet filter input` 链时才会在其中写入或清理 SSH 放行规则；而 Fail2ban 只要检测到 `nft` 可用（能 `list tables` 或存在 `/etc/nftables.conf`），就会选用 `nftables-*` 并自行维护独立的 `f2b-table`。因此，Fail2ban 使用 `nftables-*` 并不意味着 `inet filter input` 中一定存在放行规则。
- **Fail2ban 不会自动同步**：脚本只在换端成功时打印一次配置块；再次换端口后，若未重新执行配置块，Fail2ban 仍会按旧端口封禁（脚本会检测 `jail.d/sshd.local` 并提示不一致）。
- **配置块会覆盖 `jail.d/sshd.local`**：已有文件会自动备份为 `sshd.local.bak.<时间>`，不会合并自定义项；`ignoreip` 会自动加入当前管理端 IP，如不需要请在配置块中删除。

### 防火墙规则持久化（按需操作）

不同防火墙在重启后的规则保留方式不同，脚本按以下策略处理：

| 防火墙 | 脚本处理方式 | 是否需要你手动操作 |
|---|---|---|
| UFW | 自动持久化 | 无需操作 |
| firewalld | 自动持久化（`--permanent` + `--reload`） | 无需操作 |
| nftables | 存在 `/etc/nftables.conf`、已启用 `nftables.service` 且无 `fail2ban`/`docker` 等动态表时自动落盘 | 检测到动态表时会跳过，按终端提示手动更新 `/etc/nftables.conf` |
| iptables / ip6tables | 依次尝试 `netfilter-persistent save`、`/etc/iptables`、`/etc/sysconfig/iptables` | 若缺少后端且存在 `DROP`/`REJECT` 拦截规则，重启前必须手动保存 |

**什么时候必须手动保存 iptables 规则？**

- 机器默认全放行（`INPUT` 为 `ACCEPT` 且无拦截规则）：重启后规则清空不影响 SSH 登录，**无需处理**。
- 机器配过默认拦截（`DROP` 或 `REJECT`）：重启前**必须**把规则保存到磁盘，否则重启后会失联。

**Debian / Ubuntu（安装 `iptables-persistent` 并同时保存 IPv4 与 IPv6 规则）：**

```bash
apt update && apt install -y iptables-persistent
netfilter-persistent save
```

**RHEL / Rocky / AlmaLinux（使用 `iptables-services` 时）：**

```bash
iptables-save > /etc/sysconfig/iptables
ip6tables-save > /etc/sysconfig/ip6tables
```

## 核验

### 1. 只读核验

将 `<新端口>` 替换为实际端口号后执行，用于只读核验换端后的生效状态：新旧端口监听情况、`sshd` 生效配置、脚本安装路径以及机内防火墙放行规则：

```bash
ss -tlnp | grep -E ':(22|<新端口>)\b'; ufw status 2>/dev/null || true
sshd -T | grep -i '^port'
ls -l /root/linus-ssh-safeswitch.sh
iptables -S INPUT | grep linus; ip6tables -S INPUT | grep linus
```

### 2. Fail2ban 配置核验

直接通过 `fail2ban-client` 与 `systemctl` 核验 Fail2ban 的生效配置、开机自启与日志解析状态：

```bash
fail2ban-client get sshd actions
fail2ban-client get sshd action <ACTION名> port
systemctl is-enabled fail2ban
fail2ban-regex systemd-journal sshd | grep -E '^Lines:'
```

| 命令 | 作用 | 预期结果 |
|---|---|---|
| `fail2ban-client get sshd actions` | 列出 `sshd` jail 当前使用的封禁动作名 | 例如 `nftables-multiport` |
| `fail2ban-client get sshd action <ACTION名> port` | 查询该动作封禁时拦截的端口；`<ACTION名>` 取自上一条命令的输出 | 与新 SSH 端口一致 |
| `systemctl is-enabled fail2ban` | 查询 Fail2ban 是否开机自启 | `enabled` |
| `fail2ban-regex systemd-journal sshd \| grep -E '^Lines:'` | 用 `sshd` 过滤规则回放系统日志，确认能解析本机日志 | `matched` 大于 0 |

`fail2ban-regex` 会回放整个 journal（含换端口之前的历史记录），仅用于确认过滤规则可用，不代表近期有攻击。

### 3. 安全测试 Fail2ban 联动

使用 RFC 5737 保留地址 `192.0.2.123`（不面向真实主机）。无需手动区分防火墙类型，直接运行下面这条通用命令即可同时检查 Fail2ban 状态与本机防火墙规则：

```bash
fail2ban-client set sshd banip 192.0.2.123; fail2ban-client status sshd | grep 'Banned IP'; { nft list ruleset; iptables -S; ufw status; firewall-cmd --list-rich-rules; } 2>/dev/null | grep -E 'f2b|192.0.2.123'; fail2ban-client set sshd unbanip 192.0.2.123
```

按本机 action 类型，中间部分预期看到的规则特征如下（**nftables 与 ufw 路径已实机验证**，其余两类按对应 banaction 的标准行为编写）：

| action 前缀 | 预期命中的防火墙规则特征 |
|---|---|
| `nftables-*` | `table inet f2b-table`、`elements = { 192.0.2.123 }`、`chain f2b-chain` |
| `ufw` | `192.0.2.123` 的 `REJECT` / `DENY` 规则 |
| `iptables-*` | 包含 `f2b-sshd` 或 `192.0.2.123` 的 iptables 规则 |
| `firewallcmd-*` | 包含 `192.0.2.123` 的 rich rule |

各步之间使用分号连接，即使中间的检查命令无输出，最后的 `unbanip` 也一定会执行。首行 `banip` 返回 `1` 表示新封禁（`0` 表示此前已封禁），`Banned IP list` 应出现 `192.0.2.123`，末行 `unbanip` 返回 `1` 表示解封成功。该测试验证的是「Fail2ban 能否驱动 banaction 改写防火墙」，不能替代对真实失败登录是否被计入 jail 的观察，可用 `fail2ban-client status sshd` 持续观察。

### 4. 重启后验证

执行 `reboot`，重新登录后，**先不要执行 `systemctl restart fail2ban`**，直接运行：

```bash
systemctl is-active fail2ban; systemctl is-enabled fail2ban; fail2ban-client status sshd
fail2ban-client get sshd action <ACTION名> port
```

预期输出依次为 `active`、`enabled`、`sshd` jail 的状态信息（含 `Journal matches`），以及与新 SSH 端口一致的端口号。必须在手动重启服务之前检查，否则无法区分是开机自动启动，还是手动拉起的。

## 卸载与清理

脚本无常驻守护进程，删除文件后**不会自动撤销**已生效的新 SSH 端口、机内防火墙规则或 Fail2ban 配置。

### 1. 恢复 22 端口（可选）

若需改回 22 端口，请先执行（需 `/root/linus-ssh-safeswitch.sh` 存在）：

```bash
bash /root/linus-ssh-safeswitch.sh 22
```

### 2. 删除脚本与日志

```bash
rm -rf /root/linus-ssh-safeswitch.sh /root/.linus-ssh-safeswitch /var/log/linus-ssh-safeswitch.log /run/linus-ssh-safeswitch*.lock /tmp/linus-ssh-safeswitch*.sh
```

### 3. 清理残留回滚服务（仅异常中断时需要）

正常完成换端后，开机自愈服务已被注销。如果上次测试被异常中断，可检查并移除残留的回滚单元：

```bash
systemctl disable linus-ssh-rollback.service 2>/dev/null || true
rm -f /etc/systemd/system/linus-ssh-rollback.service
systemctl daemon-reload 2>/dev/null || true
```

### 4. 清理防火墙规则与 Fail2ban 配置

删除脚本文件**不会**清除脚本已写入机内防火墙的规则（UFW、firewalld、nftables、iptables 均如此）。可先查看 iptables 与 nftables 是否有残留：

```bash
iptables -S | grep linus-ssh-safeswitch; ip6tables -S | grep linus-ssh-safeswitch
nft -a list chain inet filter input 2>/dev/null | grep linus-ssh-safeswitch
```

如有输出，可按注释标记精确清理（只删除带 `linus-ssh-safeswitch` 注释的规则）：

```bash
for bin in iptables ip6tables; do
  command -v "$bin" >/dev/null 2>&1 || continue
  while read -r -a rule; do
    rule="-D"
    "$bin" "${rule[@]}"
  done < <("$bin" -S INPUT | grep -- 'linus-ssh-safeswitch')
done
if command -v nft >/dev/null 2>&1 && nft list chain inet filter input >/dev/null 2>&1; then
  nft -a list chain inet filter input | awk '/linus-ssh-safeswitch/ { print $NF }' | while read -r h; do
    nft delete rule inet filter input handle "$h"
  done
fi
```

如使用 UFW 或 firewalld，可分别执行 `ufw delete allow <端口>/tcp` 或 `firewall-cmd --permanent --remove-port=<端口>/tcp && firewall-cmd --reload` 移除对应放行规则。

**同步更新持久化配置（仅此前持久化过防火墙规则时需要）：**

上述清理命令仅移除内存中的生效规则。若此前已将规则持久化至磁盘，清理后需重新保存，否则重启后旧规则会再次加载（参见上文「防火墙规则持久化」）。

**清理或还原 Fail2ban 配置（可选）：**

若仅卸载脚本但继续使用新 SSH 端口，Fail2ban 无需调整。若已将 SSH 改回 22 端口，或不再使用脚本生成的 `/etc/fail2ban/jail.d/sshd.local`，可按原有配置情况选择以下方式并重启服务：

- 原先无自定义 `sshd.local`（删除配置并重启）：

```bash
rm -f /etc/fail2ban/jail.d/sshd.local
systemctl restart fail2ban
```

- 原先已有自定义 `sshd.local`（查看并还原自动备份，再重启）：

```bash
ls -la /etc/fail2ban/jail.d/sshd.local.bak.*
mv -f /etc/fail2ban/jail.d/sshd.local.bak.<时间戳> /etc/fail2ban/jail.d/sshd.local
systemctl restart fail2ban
```

### 5. 彻底卸载 Fail2ban（可选）

以下命令将卸载 Fail2ban 软件本身并清空其全部配置，而不仅仅是清理本脚本生成的文件。如果系统中原本就使用 Fail2ban，请勿执行。

**Debian / Ubuntu：**

```bash
systemctl stop fail2ban 2>/dev/null || true
systemctl disable fail2ban 2>/dev/null || true
apt-get purge -y fail2ban
rm -rf /etc/fail2ban
```

**RHEL / Rocky / AlmaLinux：**

```bash
systemctl stop fail2ban 2>/dev/null || true
systemctl disable fail2ban 2>/dev/null || true
dnf remove -y fail2ban
rm -rf /etc/fail2ban
```

## 测试覆盖

已在 Debian 12（bookworm，Fail2ban 1.0.2，`iptables-nft` / `nftables-multiport` 以及启用 `ufw` 0.36.2 / `banaction = ufw` 两种防火墙场景）与 Ubuntu 22.04.5 LTS（`ssh.service` 模式，`ufw` 未启用，`iptables + ip6tables`，`nftables-multiport`）上实机验证：

- 换端口、旧端口监听与规则清理、输入非 `YES` 时的回滚、`--install` 覆盖安装；
- UFW 启用状态下的换端（自动放行新端口并清理旧端口放行规则）；
- 10 分钟超时自动回滚（看门狗触发还原原端口、清理新端口规则并注销自愈服务）；
- 断电或控制台强制重启触发的开机自愈回滚（systemd `linus-ssh-rollback.service` 路径，含自动恢复原端口、清理新端口规则并注销自愈服务）；
- Fail2ban 配置核验与通用联动测试命令（`nftables-multiport` 与 `ufw` 两条路径的 `banip` / `unbanip` 均已实测通过）；
- 真实流量下的 Fail2ban 封禁计数（连续 5 次失败登录触发自动封禁，且 `table inet f2b-table` 正确拦截新 SSH 端口）；
- 重启后未手动重启服务的前提下，Fail2ban 开机自启（`active` / `enabled`）、jail 加载与 action 端口保持为新 SSH 端口。

以下路径来自源码逻辑，尚未实测，使用前建议在可随时重装的机器上小范围验证：firewalld、`ssh.socket` 模式；无 systemd 时的 crontab `@reboot` 开机自愈降级路径；`iptables-multiport` 与 `firewalld` 路径的 Fail2ban 联动测试。
