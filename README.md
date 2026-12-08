**English** | [简体中文](./README_zh.md)

# Linus SSH SafeSwitch v1.0.3

A paranoid-grade SSH port switching tool for Linux VPSs: combining **dual-port verification + power-loss/timeout auto-rollback + host firewall adaptation + guided Fail2ban setup** to minimize the risk of remote lockout while keeping your existing configuration structure clean.

Repository: [https://github.com/Ravexium/linus-ssh-safeswitch](https://github.com/Ravexium/linus-ssh-safeswitch)

## Core Features

- **Smooth Dual-Port Transition**: Listens on both old and new ports simultaneously; only closes the old port and persists the final configuration after you open a separate terminal, verify login on the new port, and type uppercase `YES`.
- **Visible Cancellation & Rollback**: Any input other than uppercase `YES` (including lowercase `yes`) is treated as a cancellation. Upon cancellation, timeout, or session drop, the script automatically rolls back, prints clear "Rolling back" and "Rollback succeeded/failed" status messages in the terminal, and logs full details.
- **10-Minute / Power-Loss Auto-Rollback**: Built-in anti-race mutex lock and self-contained watchdog automatically restore your SSH configuration and any firewall rules added by this tool if confirmation times out, your session drops, or the server unexpectedly reboots.
- **Boot Self-Healing (Test Window Only)**: During the dual-port test window (before `YES` is confirmed), the script registers and enables `linus-ssh-rollback.service` (falling back to crontab `@reboot` on non-systemd systems; fallback path untested). Once `YES` is confirmed, this service/entry is immediately disabled and removed. If you get locked out during testing, simply reboot the VPS via your cloud provider's console—on boot, it will automatically revert to the old port and clean up the new port configuration and firewall rules added by this script.
- **Broad Architecture & Firewall Adaptation**: Built for Debian / Ubuntu and other mainstream distributions, designed to support both `sshd_config.d` and `ssh.socket` architectures (`ssh.socket` path untested), with integrated support for SELinux, UFW, firewalld, nftables, and iptables (IPv4 + IPv6).
- **Guided Fail2ban Integration (Semi-Automatic)**: After switching ports, generates a ready-to-paste configuration command block tailored to your new port and active `banaction`, then automatically verifies the action, port, boot auto-start, and log matching. The script **never** silently modifies Fail2ban in the background—you review and execute the block yourself.

## Quick Start

Must be run as `root`. Download and launch the port switcher in one command (first run automatically installs the script to `/root/linus-ssh-safeswitch.sh`):

```bash
curl -fsSL https://raw.githubusercontent.com/Ravexium/linus-ssh-safeswitch/main/linus-ssh-safeswitch-v1.0.3.sh -o /tmp/linus-ssh-safeswitch-v1.0.3.sh && bash /tmp/linus-ssh-safeswitch-v1.0.3.sh
```

It is recommended to verify the SHA256 checksum (against the GitHub Release notes or your local record) before running.

Do **not** run via `curl ... | bash`, and do **not** paste the script source directly into an active shell to invoke functions manually: under those execution methods the script is not a regular file, so it **will not** auto-install to `/root/linus-ssh-safeswitch.sh` (the script will explicitly warn you).

### Common Commands

- Daily interactive switch: `bash /root/linus-ssh-safeswitch.sh`
- Quick switch with port argument: `bash /root/linus-ssh-safeswitch.sh <NEW_PORT>`
- Force overwrite / update: `bash /tmp/linus-ssh-safeswitch-v1.0.3.sh --installForce overwrite/reinstall: bash /tmp/linus-ssh-safeswitch-v1.0.3.sh --install (continues into the port-switching prompt after overwriting; if you only want to update the script, press Ctrl+C once the update confirmation appears)`
- Force overwrite / update and switch immediately: `bash /tmp/linus-ssh-safeswitch-v1.0.3.sh --install <NEW_PORT>`

## Confirmation Rules

- **With Port Argument** (Quick mode): You only need to enter uppercase `YES` once at the `"Confirm new port is accessible?"` prompt after dual-port listening is active.
- **Interactive Mode** (No arguments): Requires entering uppercase `YES` twice—first before any changes are made, and second after dual-port listening is active.
- Entering anything other than `YES` at the first prompt: Cancels immediately with zero system modifications.
- Entering anything other than `YES` at the second prompt: Treats it as a cancellation, triggers an automatic rollback, and prints the rollback result.

## Important Notes

- **Always Allow the New Port on Your Cloud Firewall**: This script only configures the host-level firewall inside the OS. You must manually allow inbound TCP traffic on the **new port** in your cloud provider's Security Group or Network ACL. Once dual-port listening is ready, open the new port in your cloud console first, then test logging in from a separate terminal—**do not close** your existing active SSH session. Only tighten or remove the old port rule (e.g., port 22) after confirmation succeeds. (If your cloud security group allows all inbound traffic by default, no extra cloud-side action is needed.)
- **Single-Port Prerequisite**: Only manages environments with a single active SSH listening port. If multiple `Port` directives exist in your configuration or `sshd -T` reports multiple ports, the script will safely abort and ask you to resolve the conflict first.
- **Fail2ban Setup Is Optional**: The post-switch Fail2ban command block is wrapped in `{ ... }` to prevent partial execution during copy-paste. If your cursor stops at the trailing `}` after pasting, simply press **Enter** once to execute it.
- **Two-Layer Persistence in Fail2ban**: Configuration is written to disk (`/etc/fail2ban/jail.d/sshd.local`) and the service is enabled at boot; however, actual firewall ban tables or rules are created dynamically by Fail2ban only when a ban is first triggered (true for nftables, UFW, firewalld, etc.). Seeing no ban rules immediately after setup or reboot does not mean Fail2ban is inactive.
- **nftables Allow & Ban Rules Are Independent**: Unlike UFW, firewalld, and iptables—which ship with fixed default chains—some systems (such as Debian 12 using `iptables-nft` by default) do not pre-create an `inet filter input` chain. This script only adds or removes SSH allow rules in `inet filter input` if that chain already exists on your system. Meanwhile, Fail2ban selects `nftables-*` whenever `nft` is available (`nft list tables` succeeds or `/etc/nftables.conf` exists) and manages its own separate `f2b-table`. Therefore, Fail2ban using `nftables-*` does not imply an allow rule exists in `inet filter input`.
- **Fail2ban Does Not Auto-Sync on Subsequent Switches**: The script prints the Fail2ban configuration block once upon a successful port switch. If you switch ports again later without re-running the updated block, Fail2ban will keep banning on the old port (the script checks `jail.d/sshd.local` and warns you of any mismatch).
- **Configuration Block Overwrites `jail.d/sshd.local`**: Any existing file is automatically backed up to `sshd.local.bak.<timestamp>` rather than merged; `ignoreip` automatically includes your current client IP—remove it from the block before running if you do not want it whitelisted.

### Firewall Rule Persistence (As Needed)

Different firewalls persist rules across reboots differently. The script handles them as follows:

| Firewall | Script Handling | Manual Action Required? |
|---|---|---|
| UFW | Automatically persisted | None |
| firewalld | Automatically persisted (`--permanent` + `--reload`) | None |
| nftables | Automatically saved to `/etc/nftables.conf` when `/etc/nftables.conf` exists, `nftables.service` is enabled, and no dynamic tables (`fail2ban`, `docker`, etc.) are present | Skipped if dynamic tables exist; follow the terminal prompt to update `/etc/nftables.conf` manually |
| iptables / ip6tables | Tries `netfilter-persistent save`, `/etc/iptables`, and `/etc/sysconfig/iptables` in order | If no persistence backend exists **and** `DROP`/`REJECT` rules are active, you must save rules manually before rebooting |

**When must you manually save `iptables` rules?**

- Default-allow policy (`INPUT` policy is `ACCEPT` with no blocking rules): Losing in-memory rules on reboot will not block SSH access—**no action needed**.
- Default-deny or restrictive policy (`DROP` or `REJECT` rules present): You **must** save rules to disk before rebooting, or you will be locked out after restart.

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

### 1. Read-Only Status Verification

Replace `<NEW_PORT>` with your actual port number and run the following commands to inspect port listeners, effective `sshd` settings, script installation path, and host firewall rules:

```bash
ss -tlnp | grep -E ':(22|<NEW_PORT>)\b'; ufw status 2>/dev/null || true
sshd -T | grep -i '^port'
ls -l /root/linus-ssh-safeswitch.sh
iptables -S INPUT | grep linus; ip6tables -S INPUT | grep linus
```

### 2. Fail2ban Configuration Verification

Verify Fail2ban's active configuration, boot auto-start status, and journal log parsing using `fail2ban-client` and `systemctl`:

```bash
fail2ban-client get sshd actions
fail2ban-client get sshd action <ACTION_NAME> port
systemctl is-enabled fail2ban
fail2ban-regex systemd-journal sshd | grep -E '^Lines:'
```

| Command | Purpose | Expected Output |
|---|---|---|
| `fail2ban-client get sshd actions` | Lists the active ban action name for the `sshd` jail | e.g., `nftables-multiport` |
| `fail2ban-client get sshd action <ACTION_NAME> port` | Queries the port blocked by that ban action (`<ACTION_NAME>` from the previous command) | Matches your new SSH port |
| `systemctl is-enabled fail2ban` | Checks whether Fail2ban is enabled at boot | `enabled` |
| `fail2ban-regex systemd-journal sshd \| grep -E '^Lines:'` | Replays system logs against the `sshd` filter to confirm log parsing works | `matched` greater than `0` |

`fail2ban-regex` replays the entire journal (including historical entries prior to the port switch) solely to verify that the filter works; matches do not necessarily indicate recent attacks.

### 3. Safe Fail2ban Ban/Unban Integration Test

Uses the RFC 5737 documentation IP `192.0.2.123` (never routable to a real host). Run this universal one-liner to test Fail2ban's firewall integration regardless of which firewall backend your server uses:

```bash
fail2ban-client set sshd banip 192.0.2.123; fail2ban-client status sshd | grep 'Banned IP'; { nft list ruleset; iptables -S; ufw status; firewall-cmd --list-rich-rules; } 2>/dev/null | grep -E 'f2b|192.0.2.123'; fail2ban-client set sshd unbanip 192.0.2.123
```

Depending on your active `banaction`, expect to see the following rule pattern in the middle output (**only the `nftables` path has been verified on a live host**; the other three follow standard `banaction` behavior):

| Action Prefix | Expected Firewall Rule Signature |
|---|---|
| `nftables-*` | `table inet f2b-table`, `elements = { 192.0.2.123 }`, `chain f2b-chain` |
| `ufw` | `REJECT` / `DENY` rule for `192.0.2.123` |
| `iptables-*` | iptables rule referencing `f2b-sshd` or `192.0.2.123` |
| `firewallcmd-*` | Rich rule referencing `192.0.2.123` |

Commands are separated by semicolons (`;`), ensuring `unbanip` always runs even if the middle inspection produces no output. The initial `banip` returns `1` for a newly banned IP (`0` if already banned), `Banned IP list` should display `192.0.2.123`, and the final `unbanip` returns `1` upon successful removal. This verifies that Fail2ban can manipulate your firewall via `banaction`; to monitor live failed login attempts, observe `fail2ban-client status sshd`.

### 4. Post-Reboot Verification

Run `reboot`. After logging back in, **do not run `systemctl restart fail2ban` first**—immediately run:

```bash
systemctl is-active fail2ban; systemctl is-enabled fail2ban; fail2ban-client status sshd
fail2ban-client get sshd action <ACTION_NAME> port
```

Expected outputs are `active`, `enabled`, the `sshd` jail status (including `Journal matches`), and your new SSH port number. You must check before manually restarting the service to confirm it started automatically on boot.

## Uninstallation & Cleanup

The script runs no persistent background daemon; deleting its files **will not automatically revert** your active SSH port, host firewall rules, or Fail2ban configuration.

### 1. Revert to Port 22 (Optional)

If you wish to switch back to port 22, run this first (requires `/root/linus-ssh-safeswitch.sh` to still exist):

```bash
bash /root/linus-ssh-safeswitch.sh 22
```

### 2. Remove Script Files & Logs

```bash
rm -rf /root/linus-ssh-safeswitch.sh /root/.linus-ssh-safeswitch /var/log/linus-ssh-safeswitch.log /run/linus-ssh-safeswitch*.lock /tmp/linus-ssh-safeswitch*.sh
```

### 3. Clean Up Residual Rollback Service (Only Needed After Abnormal Interruption)

After a normal port switch, the boot self-healing service is automatically unregistered. If a previous test run was abnormally interrupted, inspect and remove any leftover rollback unit:

```bash
systemctl disable linus-ssh-rollback.service 2>/dev/null || true
rm -f /etc/systemd/system/linus-ssh-rollback.service
systemctl daemon-reload 2>/dev/null || true
```

### 4. Clean Up Firewall Rules & Fail2ban Configuration

Deleting the script files **does not** remove firewall rules previously added by the script (true for UFW, firewalld, nftables, and iptables). First check whether any rules remain in `iptables` or `nftables`:

```bash
iptables -S | grep linus-ssh-safeswitch; ip6tables -S | grep linus-ssh-safeswitch
nft -a list chain inet filter input 2>/dev/null | grep linus-ssh-safeswitch
```

If rules appear, remove only those tagged with the `linus-ssh-safeswitch` comment:

```bash
for bin in iptables ip6tables; do
  command -v "$bin" >/dev/null 2>&1 || continue
  while read -r -a rule; do
    rule[0]="-D"
    "$bin" "${rule[@]}"
  done < <("$bin" -S INPUT | grep -- 'linus-ssh-safeswitch')
done
if command -v nft >/dev/null 2>&1 && nft list chain inet filter input >/dev/null 2>&1; then
  nft -a list chain inet filter input | awk '/linus-ssh-safeswitch/ { print $NF }' | while read -r h; do
    nft delete rule inet filter input handle "$h"
  done
fi
```

If using UFW or firewalld, remove the corresponding allow rule via `ufw delete allow <PORT>/tcp` or `firewall-cmd --permanent --remove-port=<PORT>/tcp && firewall-cmd --reload`.

**Sync Persistent Firewall Rules (Only Needed If Rules Were Previously Persisted):**

The cleanup commands above only remove active rules from memory. If you previously saved firewall rules to disk, save them again after cleanup so old rules do not reload on reboot (see *Firewall Rule Persistence* above).

**Clean Up or Restore Fail2ban Configuration (Optional):**

If you are only uninstalling the script while keeping your new SSH port, no Fail2ban changes are needed. If you reverted SSH to port 22 or no longer wish to use `/etc/fail2ban/jail.d/sshd.local` generated by this script, choose the matching option below and restart Fail2ban:

- No prior custom `sshd.local` (remove file and restart):

```bash
rm -f /etc/fail2ban/jail.d/sshd.local
systemctl restart fail2ban
```

- Existing custom `sshd.local` was backed up (inspect, restore automatic backup, and restart):

```bash
ls -la /etc/fail2ban/jail.d/sshd.local.bak.*
mv -f /etc/fail2ban/jail.d/sshd.local.bak.<TIMESTAMP> /etc/fail2ban/jail.d/sshd.local
systemctl restart fail2ban
```

### 5. Completely Uninstall Fail2ban (Optional)

The commands below remove Fail2ban itself and wipe all of its configuration files—not just files created by this script. **Do not run** if your system already relied on Fail2ban independently.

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

Verified on Debian 12 (bookworm, Fail2ban 1.0.2, iptables-nft, nftables-multiport) and Ubuntu 22.04.5 LTS (ssh.service mode, ufw inactive, iptables + ip6tables, nftables-multiport):

- Port switching, cleanup of old port listeners and firewall rules, rollback when entering anything other than `YES`, and `--install` overwrite installation;
- 10-minute timeout auto-rollback (watchdog reverts to original port, cleans up new port rules, and unregisters the self-healing service);
- Boot self-healing rollback triggered by simulated power loss / forced console reboot (systemd `linus-ssh-rollback.service` path, including automatic port restoration, cleanup of new port rules, and service removal);
- Fail2ban configuration verification and universal integration test command (`nftables` path `banip` / `unbanip`);
- Live Fail2ban ban counter under real failed login traffic (5 consecutive failed login attempts trigger an automatic ban, and `table inet f2b-table` properly blocks traffic on the new SSH port);
- Post-reboot persistence without manually restarting Fail2ban: service auto-starts (`active` / `enabled`), `sshd` jail loads cleanly, and the ban action port remains set to the new SSH port.

The following code paths are implemented from source logic and have not yet been tested on live hardware—test on a disposable VM before relying on them in production: UFW, firewalld, and `ssh.socket` mode; crontab `@reboot` boot self-healing fallback on non-systemd hosts; and Fail2ban integration tests for UFW, `iptables-multiport`, and firewalld paths.
