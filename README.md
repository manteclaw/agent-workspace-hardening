# agent-workspace-hardening

Lock down an agent workspace on disk — file permissions plus the OS-level
leak paths (core dumps and swap) that quietly copy key material to disk.

Encryption at rest protects files you remembered to encrypt. This repo covers
the layer underneath: `.env` files sitting at 644, seed files group-readable,
and a crashed process dumping its memory — private keys included — into a
core file anyone on the box can read. Two small stdlib-only tools, both
**read-only by default**: `check`/`audit` report, and `apply` is an explicit
opt-in because it changes permissions and system settings.

## What's in here

| File | What it does |
|---|---|
| `harden-permissions.py` | Enforces owner-only modes on `.env`, key, seed and private files, and on state/vault/shard dirs, using a glob rule table. Modes: `check` (default), `audit`, `apply`. |
| `core-dump-hardening.py` | Checks/applies core-dump and swap hardening: core ulimit, `kernel.core_pattern`, apport, swap encryption, memlock limit. Modes: `check` (default), `audit`, `apply`. |

## The rule table (harden-permissions.py)

| Pattern | File mode | Dir mode | Why |
|---|---|---|---|
| `**/.env` | 600 | 700 | Environment files — owner read/write only |
| `**/*key*.json` | 600 | 700 | JSON key files |
| `**/*seed*` | 600 | 700 | Seed phrase files |
| `**/*private*` | 600 | 700 | Private key files |
| `.state/*` | 600 | 700 | State files (non-recursive) |
| `.vault/*` | 600 | 700 | Vault files (non-recursive) |
| `.shards/*` | 600 | 700 | Shamir shards (non-recursive) |
| `scripts/*.py` | 750 | 700 | Scripts — owner execute, group read |
| `projects/*/.env` | 600 | 700 | Project env files |
| `logs/*` | 640 | 750 | Logs — owner/group read (may contain traces) |

The workspace root itself is expected at 750. `audit` additionally scans for
world-readable files whose first bytes contain secret-like markers
(`PRIVATE_KEY`, `API_KEY`, `SECRET`, `SEED`, `mnemonic`) and flags them.
`venv`, `node_modules`, `__pycache__` and similar dirs are excluded.

## Quick start

```bash
# See what WOULD change (changes nothing) — run against any directory:
python3 harden-permissions.py --workspace ~/my-agent-workspace
python3 harden-permissions.py audit --workspace ~/my-agent-workspace

# Apply the permission rules once you agree with the report:
python3 harden-permissions.py apply --workspace ~/my-agent-workspace

# Core dumps / swap — check first (read-only):
python3 core-dump-hardening.py
python3 core-dump-hardening.py audit

# Apply the system changes (root required — edits /etc, sets a sysctl,
# disables apport):
sudo python3 core-dump-hardening.py apply
```

## Configuration

- `harden-permissions.py`: `--workspace <dir>` or the `WORKSPACE_ROOT`
  environment variable; default is the current working directory.
- `core-dump-hardening.py apply` writes a small receipt marker so you can
  tell hardening ran: `--marker-file <path>` or the `CORE_DUMP_MARKER_FILE`
  environment variable; default `~/.local/state/core-dump-hardened`.

## Limits

- Stdlib-only Python 3; Linux-oriented (sysctl, apport, limits.conf are
  Linux concepts; the permission tool works on any POSIX system).
- `core-dump-hardening.py apply` needs root and edits real system files —
  read the `check`/`audit` output first, and note some changes only take
  effect after logout/reboot.
- Swap is *reported*, not fixed: encrypting swap is a distro/install-time
  decision, and the checker says so instead of pretending to change it.
- The rule table is a starting point from one operator's workspace layout.
  Edit `RULES` to match yours — the patterns are the product, not the
  specific directory names.

## License

MIT — see `LICENSE`.
