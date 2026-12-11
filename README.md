# SSHLens

A zero-password SSH host picker, port-forward tunnel manager, `ssh-agent` inspector, and connection doctor for `omarchy-shell`. Resolves your real `~/.ssh/config` (and `Include` files) strictly read-only, shows live SSH-2.0 banner reachability and latency when opened, detects active local sessions from `/proc`, and adapts cleanly to every Omarchy theme.

![SSHLens preview](preview.png)

## Features

- **Adaptive top-bar indicator:** Shows a monochrome vector SSH emblem (`SshLensIcon`) while idle with **zero background network probes**. Automatically expands into an accent-tinted pill (`● 2 ssh · 2 tun`) whenever local `/proc` detects open SSH sessions or active port-forward tunnels.
- **Hosts tab (keyboard-first):**
  - Instant fuzzy filtering across aliases, hostnames, users, jump hosts, groups, and network tags (`↑`/`↓` select, `Enter` connect, `Esc` close), filter chips (`All` · `★` · `Online` · `Active`), and optional **collapsible host groups** derived from `# @group Name` comments, `Include` filenames, or network class.
  - Resolves `~/.ssh/config` and `Include` globs using the real `ssh -G` engine so `ProxyJump`, `Port`, `User`, `IdentityFile`, and `Match` rules match terminal `ssh` exactly.
  - Non-intrusive TCP + SSH-2.0 banner reachability & latency (ms) probed only while the popup is open (no authentication attempt).
  - One-click **Connect**, **Connect As** (inline username override + 1-click **Install Key** via `ssh-copy-id`), **SFTP** (`sftp` terminal or SFTP-capable file manager), **Copy `ssh` command** (stdin-only `wl-copy`), **Star/Pin**, **Resume Last**, and optional **Quick Bookmarks** stored in plugin settings so `~/.ssh/config` stays untouched.
- **Network tab (Online ZeroTier, Tailscale / Headscale, NetBird, WireGuard & LAN discovery):**
  - **ZeroTier:** Connects over strict HTTPS to the ZeroTier Central API (`api.zerotier.com`, using a personal API token stored `0600` locally via stdin) to list only **online/authorized** devices with their real names and managed IPs—plus a zero-token passive fallback using local `zt*` kernel neighbors (`ip -j neigh`).
  - **Tailscale / Headscale & NetBird (zero-config):** Automatically reads online peers from `tailscale status --json` and `netbird status --json` whenever either CLI is installed—zero API tokens required.
  - **WireGuard & LAN (zero-config):** Reads active `wg*` `/32` peer routes (`ip -j route show`), Avahi `_ssh._tcp` mDNS, and active LAN neighbors, resolves hostnames, runs a non-intrusive SSH-2.0 banner check on port 22 (or your remembered custom port), auto-matches `~/.ssh/config` aliases, remembers per-device SSH usernames and custom ports (`󰀄`), and connects, installs your public key (`ssh-copy-id`), or saves as a Quick Bookmark in one click. Source filter chips adapt automatically to the networks present on your machine.
- **Tunnels tab (Local, Remote & SOCKS5):**
  - Auto-discovers `LocalForward`, `RemoteForward`, and `DynamicForward` entries from `~/.ssh/config` alongside reusable saved tunnels.
  - One-click **Start / Stop** using non-interactive `BatchMode=yes` and `ExitOnForwardFailure=yes`, with live uptime, **Open in browser**, and **Copy endpoint** buttons.
- **Doctor & Agent tab:**
  - Displays loaded `ssh-agent` public key types and fingerprints from `ssh-add -l` (never reads private keys).
  - Read-only `~/.ssh/config` lint flags shadowed duplicate `Host` entries, missing `IdentityFile` paths, and overly permissive `~/.ssh` or key file modes.
  - One-click **Connection Doctor** tests DNS, TCP/SSH-2.0 banner latency, and key-only `BatchMode=yes` authentication to diagnose why a host connects or fails, with a 1-click **Install Key** (`ssh-copy-id`) button when public-key auth is rejected.
  - Lists active local `ssh` sessions & tunnels from `/proc` with a 2-click **Disconnect** action verified against PID `startTime` and ownership.
- **Localized & lightweight:** Ships in **7 languages** (`en`, `da`, `de`, `es`, `fr`, `ja`, `pt-BR`), adapts live to dark/light themes and vertical bars, and runs strictly as your user with Python 3 stdlib only.

## Dependencies

All required dependencies ship with a standard Omarchy installation:

- `openssh` (`ssh`, `ssh-add`, `ssh-copy-id`, `sftp`)
- `python3` — stdlib-only helper for config parsing, banner probing, tunnels, and `/proc` session tracking
- `xdg-terminal-exec` — launches interactive SSH / SFTP sessions in your configured Omarchy terminal
- `wl-clipboard` (`wl-copy`, `wl-paste`) *(optional)* — copies SSH commands/URLs over stdin and pastes ZeroTier tokens

## Installation

```bash
omarchy plugin add https://github.com/yanntalhouarne/omarchy-ssh-lens.git --enable --section right
```

Or install from a local copy (without symlinks):

```bash
omarchy plugin validate ./omarchy-ssh-lens
cp -r ./omarchy-ssh-lens ~/.config/omarchy/plugins/io.github.yanntalhouarne.ssh-lens
omarchy-shell shell rescanPlugins
omarchy plugin enable io.github.yanntalhouarne.ssh-lens --section right
```

## Usage & Shortcuts

| Action / Key | Behavior |
| --- | --- |
| **Left-click bar widget** | Open or close the **Hosts** dashboard |
| **Right-click bar widget** | Jump straight to the **Tunnels** tab |
| **Middle-click bar widget** | Reconnect immediately to your last SSH host |
| `↑` / `↓` / `Enter` | Navigate hosts and connect |
| `1` / `2` / `3` / `4` / `R` / `Esc` | Switch tabs / refresh & probe / close |

## Configuration

| Key | Type | Default | Description |
| --- | --- | --- | --- |
| `favoriteHosts` | `string` | `""` | Pipe-separated starred host IDs |
| `lastHost` | `string` | `""` | Last connected host ID for Resume & middle-click |
| `customBookmarks` | `string` | `"[]"` | JSON array of in-plugin quick bookmarks |
| `customTunnels` | `string` | `"[]"` | JSON array of saved local/remote/SOCKS5 tunnels |
| `defaultNetUser` | `string` | `""` | Default SSH username for newly discovered network devices |
| `deviceUsers` | `string` | `"{}"` | JSON map of remembered per-device SSH usernames |
| `devicePorts` | `string` | `"{}"` | JSON map of remembered custom non-22 SSH ports per device |
| `groupHosts` | `boolean` | `false` | Group Hosts tab into collapsible sections (`# @group`, `Include` files, or network class) |
| `collapsedGroups` | `string` | `""` | Pipe-separated collapsed host group names |
| `probeTimeoutMs` | `integer` | `1200` | Reachability probe timeout in ms (`400–4000`) |
| `showSessionPill` | `boolean` | `true` | Expand bar icon into an accent pill during active SSH/tunnels |

## Development & Verification

```bash
omarchy plugin validate .
node --test tests/ssh_model_test.mjs
python3 -B -m unittest discover -s tests -p "*_test.py" -v
omarchy agent look plugin . --set demoMode=true
```

## Updating & Removal

```bash
omarchy plugin update io.github.yanntalhouarne.ssh-lens
omarchy plugin disable io.github.yanntalhouarne.ssh-lens
```

## License

MIT — see [LICENSE](LICENSE).
