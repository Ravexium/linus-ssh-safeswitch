**English** | [简体中文](./README_zh.md)

# Linus SSH SafeSwitch v1.0.3

A paranoid-grade SSH port-switching tool for Linux VPS instances. By combining **dual-port verification, automatic timeout/power-loss rollback, host firewall integration, and guided Fail2ban setup**, it minimizes the risk of lockout when changing SSH ports remotely while keeping your existing configuration structure clean.

Repository: <https://github.com/Ravexium/linus-ssh-safeswitch>

## Key Features

- **Smooth Dual-Port Transition**: Listens on both the old and new ports simultaneously. The old port is only closed and the final configuration committed after you verify login in a separate terminal and type uppercase `YES`.
- **Transparent Cancellation & Rollback**: Entering anything other than uppercase `YES` (including lowercase `yes`) cancels the switch. On cancellation, timeout, or session drop, the script automatically rolls back, prints `Rolling back` / `Rollback complete (or failed)` to the terminal, and logs the full details.
- **10-Minute / Power-Loss Auto-Rollback**: Built-in race-free mutex lock and self-contained watchdog. If confirmation times out, the session disconnects, or the server reboots unexpectedly, it automatically restores the original SSH configuration and removes firewall rules added by this tool.
- **Boot-Time Self-Healing (Test Window Only)**: During the dual-port test window (before entering `YES`), the script registers and enables `linus-ssh-rollback.service` (falling back to a crontab `@reboot` entry on non-systemd systems; fallback path untested). Once you confirm with `YES`, this service or cron entry is immediately unregistered and deleted. If you get locked out during testing, simply reboot from your cloud console—the server will automatically revert to the old port and clean up the new port configuration and firewall rules.
- **Full Architecture & Firewall Adaptation**: Built for Debian, Ubuntu, and other major distributions. Supports both `sshd_config.d` and `ssh.socket` architectures (`ssh.socket` path untested), and integrates with SELinux, UFW, firewalld, nftables, and iptables (IPv4 + IPv6).
- **Guided Fail2ban Integration (Semi-Automatic)**: After a successful port switch, generates a ready-to-paste configuration block tailored to your new port and local `banaction`, and automatically verifies the action, port, boot persistence, and log matching. The script **never** modifies Fail2ban silently in the background—you stay in control.

## Quick Start

Run as `root`. Download and start the port switch in one command (on first run, it automatically installs itself to `/root/linus-ssh-safeswitch.sh`):

```bash
curl -fsSL [https://raw.githubusercontent.com/Ravexium/linus-ssh-safeswitch/main/linus-ssh-safeswitch-v1.0.3.sh](https://raw.githubusercontent.com/Ravexium/linus-ssh-safeswitch/main/linus-ssh-safeswitch-v1.0.3.sh) -o /tmp/linus-ssh-safeswitch-v1.0.3.sh && bash /tmp/linus-ssh-safeswitch-v1.0.3.sh
```

We recommend verifying the checksum against the release notes or your recorded SHA256 before executing.

Do **not** use `curl ... | bash`, and do not paste the script source directly into an interactive shell to invoke functions manually: under those execution methods, the script is not a regular file, will **not** auto-install to `/root/linus-ssh-safeswitch.sh`, and will explicitly warn you.

### Common Commands

- Interactive port switch: `bash /root/linus-ssh-safeswitch.sh`
- Quick switch with port argument: `bash /root/linus-ssh-safeswitch.sh <NEW_PORT>`
- Force overwrite/update: `bash /tmp/linus-ssh-safeswitch-v1.0.3.sh --install` (continues into the port-switch flow; if you only want to update the script, press `Ctrl+C` once you see the update confirmation)
- Help & version: `bash /root/linus-ssh-safeswitch.sh -h | --help | -v | --version`

## Confirmation Rules

- **With port argument** (quick mode): Type uppercase `YES` once at the `"Confirm new port login works?"` prompt after dual-port listening is ready.
- **Interactive mode** (no arguments): Type uppercase `YES` twice—once before any changes are made, and once after dual-port listening is ready.
- Typing anything other than `YES` at the first prompt: Cancels immediately without making any changes.
- Typing anything other than `YES` at the second prompt: Treats it as a cancellation, automatically rolls back, and prints the rollback result.

## Important Notes

- **Always open the new port in your cloud firewall**: This script only manages the host-level firewall; cloud provider security groups or network ACLs must be updated manually. Once dual-port listening is ready, allow inbound TCP on the **new port** in your cloud console, then test logging in from a separate terminal. **Do not close** your existing session. Only tighten or remove the old port (e.g., 22) rule after confirming the new port works. (No extra action is needed if your cloud security group allows all inbound traffic.)
- **Single-port prerequisite**: Only manages environments with a single SSH listening port. If multiple `Port` directives exist or `sshd -T` reports multiple ports, the script aborts and asks you to resolve the conflict first.
- **Fail2ban setup is optional**: The generated Fail2ban block is wrapped in `{ ... }` for paste-truncation protection. If the cursor pauses at the trailing `}` after pasting, press **Enter** once to execute the entire block.
- **Fail2ban persistence has two layers**: Configuration is written to disk (`/etc/fail2ban/jail.d/sshd.local`) and the service is enabled at boot. However, firewall ban tables or rules are created dynamically by Fail2ban only upon the first ban (true for nftables, UFW, firewalld, etc.). Seeing no ban rules immediately after setup or reboot does not mean the configuration is inactive.
- **nftables allow rules and ban rules are independent**: Unlike UFW, firewalld, or iptables, some systems (such as Debian 12 using `iptables-nft` by default) do not pre-create an `inet filter input` chain. The script only writes or cleans up SSH allow rules in `inet filter input` if that chain already exists. Meanwhile, Fail2ban selects `nftables-*` whenever `nft` is usable (can `list tables` or `/etc/nftables.conf` exists) and maintains its own `f2b-table`. Thus, Fail2ban using `nftables-*` does not imply `inet filter input` contains SSH allow rules.
- **Fail2ban does not auto-sync**: The script only prints the Fail2ban block upon a successful port switch. If you change the SSH port again later without re-running the block, Fail2ban will still monitor the old port (the script checks `jail.d/sshd.local` and warns you of any mismatch).
- **The block overwrites `jail.d/sshd.local`**: Any existing file is automatically backed up to `sshd.local.bak.<timestamp>`, and custom settings are not merged. Your current management IP is automatically added to `ignoreip`—remove it from the block if not desired.

### Firewall Rule Persistence (As Needed)

Different firewalls persist rules across reboots differently. The script handles them as follows:

| Firewall | Script Behavior | Manual Action Required? |
|---|---|---|
| UFW | Automatically persisted | None |
| firewalld | Automatically persisted (`--permanent` + `--reload`) | None |
| nftables | Auto-saved if `/etc/nftables.conf` exists, `nftables.service` is enabled, and no dynamic tables (`fail2ban`/`docker`) are present | Skips if dynamic tables are detected; follow terminal prompt to update `/etc/nftables.conf` manually |
| iptables / ip6tables | Tries `netfilter-persistent save`, `/etc/iptables`, then `/etc/sysconfig/iptables` | If no persistence backend is found and `DROP`/`REJECT` rules exist, you must save manually before rebooting |

**When must you manually save iptables rules?**

- Default-allow (`INPUT` policy is `ACCEPT` with no blocking rules): Rules clearing on reboot will not affect SSH access—**no action needed**.
- Default-deny (`DROP` or `REJECT` rules configured): You **must** save rules to disk before rebooting, or you will lose access.

**Debian / Ubuntu (install `iptables-persistent` and save both IPv4 & IPv6 rules):**

```bash
apt update && apt install -y iptables-persistent
netfilter-persistent save
```

**RHEL / Rocky / AlmaLinux (when using `iptables-services`):**

```bash
iptables-save > /etc/sysconfig/iptables
ip6tables-save > /etc/sysconfig/ip6tables
```

## Verification

### 1. Read-Only Verification

Replace `<NEW_PORT>` with your actual port number to inspect active listeners, effective `sshd` configuration, script installation path, and host firewall allow rules:

```bash
ss -tlnp | grep -E ':(22|<NEW_PORT>)\b'; ufw status 2>/dev/null || true
sshd -T | grep -i '^port'
ls -l /root/linus-ssh-safeswitch.sh
iptables -S INPUT | grep linus; ip6tables -S INPUT | grep linus
```

### 2. Fail2ban Configuration Verification

Verify Fail2ban's active configuration, boot-time enablement, and journal log parsing directly via `fail2ban-client` and `systemctl`:

```bash
fail2ban-client get sshd actions
fail2ban-client get sshd action <ACTION_NAME> port
systemctl is-enabled fail2ban
fail2ban-regex systemd-journal sshd | grep -E '^Lines:'
```

| Command | Purpose | Expected Output |
|---|---|---|
| `fail2ban-client get sshd actions` | Lists the active ban action(s) for the `sshd` jail | e.g., `nftables-multiport` or `ufw` |
| `fail2ban-client get sshd action <ACTION_NAME> port` | Checks the port monitored by that action (`<ACTION_NAME>` from the command above) | Matches your new SSH port |
| `systemctl is-enabled fail2ban` | Checks whether Fail2ban starts on boot | `enabled` |
| `fail2ban-regex systemd-journal sshd \| grep -E '^Lines:'` | Replays the system journal against the `sshd` filter to confirm log parsing | `matched` > 0 |

`fail2ban-regex` replays the entire journal (including history prior to the port switch); it only confirms the filter can parse local logs and does not indicate recent attacks.

### 3. Safe Fail2ban Integration Test

Uses the RFC 5737 reserved IP `192.0.2.123` (never routed to real hosts). Regardless of your firewall backend, run this universal one-liner to check both Fail2ban state and host firewall rules:

```bash
fail2ban-client set sshd banip 192.0.2.123; fail2ban-client status sshd | grep 'Banned IP'; { nft list ruleset; iptables -S; ufw status; firewall-cmd --list-rich-rules; } 2>/dev/null | grep -E 'f2b|192.0.2.123'; fail2ban-client set sshd unbanip 192.0.2.123
```

Expected firewall rule signatures by action prefix (**both `nftables` and `ufw` paths have been verified on live servers**; the other two are based on standard `banaction` behavior):

| Action Prefix | Expected Firewall Rule Signature |
|---|---|
| `nftables-*` | `table inet f2b-table`, `elements = { 192.0.2.123 }`, `chain f2b-chain` |
| `ufw` | `REJECT` / `DENY` rule for `192.0.2.123` |
| `iptables-*` | iptables rule containing `f2b-sshd` or `192.0.2.123` |
| `firewallcmd-*` | rich rule containing `192.0.2.123` |

Commands are semicolon-separated, so `unbanip` always executes even if the middle check produces no output. The first `banip` returns `1` for a new ban (`0` if already banned), `Banned IP list` should show `192.0.2.123`, and the final `unbanip` returns `1` on successful unban. This tests whether Fail2ban can drive `banaction` to update the firewall; to observe real failed-login counting, monitor `fail2ban-client status sshd`.

### 4. Post-Reboot Verification

Run `reboot`. After logging back in, **do not run `systemctl restart fail2ban` first**—run:

```bash
systemctl is-active fail2ban; systemctl is-enabled fail2ban; fail2ban-client status sshd
fail2ban-client get sshd action <ACTION_NAME> port
```

Expected output: `active`, `enabled`, `sshd` jail status (including `Journal matches`), and the port matching your new SSH port. Checking before any manual restart is essential to confirm Fail2ban started automatically on boot.

## Uninstall & Cleanup

The script has no resident daemon. Deleting the script file **will not** automatically revert your new SSH port, host firewall rules, or Fail2ban configuration.

### 1. Revert to Port 22 (Optional)

If you want to switch back to port 22 first (requires `/root/linus-ssh-safeswitch.sh` to exist):

```bash
bash /root/linus-ssh-safeswitch.sh 22
```

### 2. Remove Script & Logs

```bash
rm -rf /root/linus-ssh-safeswitch.sh /root/.linus-ssh-safeswitch /var/log/linus-ssh-safeswitch.log /run/linus-ssh-safeswitch*.lock /tmp/linus-ssh-safeswitch*.sh
```

### 3. Clean Up Residual Rollback Service (Only After Abnormal Interruption)

After a normal port switch, the boot-time self-healing service is already unregistered. If a previous test was abnormally interrupted, check and remove any leftover unit:

```bash
systemctl disable linus-ssh-rollback.service 2>/dev/null || true
rm -f /etc/systemd/system/linus-ssh-rollback.service
systemctl daemon-reload 2>/dev/null || true
```

### 4. Clean Up Firewall Rules & Fail2ban Configuration

Deleting the script **does not** remove firewall rules it previously added (true for UFW, firewalld, nftables, and iptables). Check for leftover iptables or nftables rules first:

```bash
iptables -S | grep linus-ssh-safeswitch; ip6tables -S | grep linus-ssh-safeswitch
nft -a list chain inet filter input 2>/dev/null | grep linus-ssh-safeswitch
```

If any are found, remove only rules tagged with the `linus-ssh-safeswitch` comment:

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

For UFW or firewalld, run `ufw delete allow <PORT>/tcp` or `firewall-cmd --permanent --remove-port=<PORT>/tcp && firewall-cmd --reload`, respectively.

**Sync persistent firewall configs (only if you previously persisted rules to disk):**

The cleanup commands above only remove active in-memory rules. If you previously saved rules to disk, re-save them after cleanup so old rules do not reload on reboot (see *Firewall Rule Persistence* above).

**Remove or restore Fail2ban configuration (Optional):**

If you are only uninstalling the script while keeping your new SSH port, no Fail2ban changes are needed. If you reverted to port 22 or no longer want `/etc/fail2ban/jail.d/sshd.local`, choose the matching option and restart Fail2ban:

- No prior custom `sshd.local` (remove and restart):

```bash
rm -f /etc/fail2ban/jail.d/sshd.local
systemctl restart fail2ban
```

- Had a prior custom `sshd.local` (restore automatic backup and restart):

```bash
ls -la /etc/fail2ban/jail.d/sshd.local.bak.*
mv -f /etc/fail2ban/jail.d/sshd.local.bak.<TIMESTAMP> /etc/fail2ban/jail.d/sshd.local
systemctl restart fail2ban
```

### 5. Completely Uninstall Fail2ban (Optional)

The following commands purge Fail2ban itself and all its configuration—not just files created by this script. Do not run if you already use Fail2ban on the server.

**Debian / Ubuntu:**

```bash
systemctl stop fail2ban 2>/dev/null || true
systemctl disable fail2ban 2>/dev/null || true
apt-get purge -y fail2ban
rm -rf /etc/fail2ban
```

**RHEL / Rocky / AlmaLinux:**

```bash
systemctl stop fail2ban 2>/dev/null || true
systemctl disable fail2ban 2>/dev/null || true
dnf remove -y fail2ban
rm -rf /etc/fail2ban
```

## Test Coverage

Verified on live servers running **Debian 12 (bookworm)** (Fail2ban 1.0.2, tested under both `iptables-nft` / `nftables-multiport` and active `ufw` 0.36.2 / `banaction = ufw`) and **Ubuntu 22.04.5 LTS** (`ssh.service` mode, `ufw` inactive, `iptables + ip6tables`, `nftables-multiport`):

- Port switching, old-port listener & rule cleanup, rollback on non-`YES` input, and `--install` overwrite installation;
- Port switching with UFW active (automatically allowing the new port and removing the old port allow rule);
- 10-minute timeout auto-rollback (watchdog restores the original port, cleans up new-port rules, and unregisters the self-healing service);
- Boot-time self-healing rollback triggered by power loss or console hard reboot (systemd `linus-ssh-rollback.service` path, including restoring the original port, cleaning up new-port rules, and unregistering the service);
- Fail2ban configuration verification and universal integration test (`banip` / `unbanip` verified on both `nftables-multiport` and `ufw` paths);
- Real-traffic Fail2ban ban counting (5 consecutive failed logins trigger an automatic ban, with `table inet f2b-table` blocking the new SSH port);
- Post-reboot persistence without manual service restarts: Fail2ban starts automatically (`active` / `enabled`), loads the `sshd` jail, and retains the new SSH port in its action.

The following paths are derived from source logic and have **not yet been tested on live servers**—we recommend testing on a disposable machine before production use: `firewalld`, `ssh.socket` mode, the crontab `@reboot` fallback path on non-systemd systems, and Fail2ban integration tests for `iptables-multiport` and `firewalld`.
