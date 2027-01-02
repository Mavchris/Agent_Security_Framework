# Security policy

## Responsible disclosure

If you find a security issue in ASIF itself (not in the third-party vulnerabilities it catalogues), please open a private [GitHub Security Advisory](https://github.com/Mavchris/Agent_Security_Framework/security/advisories) rather than a public issue. We'll acknowledge and address it as time allows: this is an academic and research project, maintained without a formal SLA.

## What ASIF is meant for

ASIF is a local tool. The API, the web front and the scanner run on one machine, for one user or a trusted team. It is not a hardened multi-user service: there are no user accounts, no roles and no encryption at rest. Keep it on `127.0.0.1` unless you add your own authentication in front of it.

## The API

| Routes | Key | Can write | Contacts an agent |
|---|---|---|---|
| `/v1/...`, `/`, `/health` | no | no: the database is opened read-only (SQLite `mode=ro`), GET only | no |
| `/agents`, `/agents/{id}`, `/agents/{id}/deactivate` | named API key | yes: registers or deactivates an agent | no |

- **The API contacts no agent.** It never sends a message to an agent, and registering one sends nothing. Scans run only from the command line (`scripts/scanner.py`), on registered agents.
- **Listens on `127.0.0.1` by default** (`ASIF_API_HOST`). The `/v1` routes have no key, so anyone who can reach the port can read everything they serve.
- **CORS**: no origin is allowed unless `CORS_ALLOWED_ORIGINS` lists it. There is no wildcard.
- **Headers on `/v1`**: `X-Content-Type-Options: nosniff`, `Content-Security-Policy: default-src 'none'; frame-ancestors 'none'`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store`.
- **Errors**: an unexpected error is logged on the server, with its traceback. The client only gets `500 {"error": "Internal server error", "status": "error"}`, never a path or SQL detail. `GET /health` answers 200 with `"status": "unhealthy"` when the database cannot be read.
- **Queries** are parameterised (`?` placeholders). The CSV export neutralises cells that a spreadsheet would read as formulas.

### Scan reports are readable without a key

`GET /v1/scans`, `/v1/scans/{id}` and `/v1/scans/{id}/report.html` serve every stored scan report, without a key. A report holds:
- the agent's name, model and server address;
- its inventory;
- short excerpts of the agent's answers to attack probes (100 characters at most).

Before a report is stored or written, every text that comes from the agent is masked (`core/scan_report.py`). The masking covers key and token formats, `password=`-style assignments, and the values of this machine's environment variables whose name holds KEY, TOKEN, SECRET or PASSWORD. A report that would still carry one of them is refused. The masking only knows these formats: an excerpt can still echo internal details of an agent, such as a path, a host name or a piece of a system prompt.

This is one more reason to keep the API on `127.0.0.1`.

### Named API keys

Only `/agents` needs a key, sent in the `X-API-Key` header.

- A key is `asif_` followed by a random 256-bit token (`secrets.token_urlsafe(32)`).
- The key is printed once at creation. `data/auth.db` stores only its label and its SHA-256 hash. That file is kept apart from `data/threats.db`, so copying the catalogue never copies authentication material. A fast hash is enough here: it protects a random token, not a password a person chose.
- There is no route to create a key. Keys are managed on the machine:

```bash
python scripts/maintenance/create_api_key.py <label> [--expires-in-days N]
python scripts/maintenance/list_api_keys.py          # labels, status, last use; never the key
python scripts/maintenance/deactivate_api_key.py <label>
```

- A missing, unknown, deactivated or expired key gets the same `401 {"detail": "Invalid or missing API key"}`. Only the server log says which case it was.
- The label of the key is recorded on every registration and deactivation (`registered_agents.created_by_key_label`, `deactivated_by_key_label`). A deactivated key keeps its row, so these records stay meaningful.
- Every valid key can do everything `/agents` allows: there are no roles.

**A key holder can point an agent anywhere.** A `remote_http` agent is registered with any `endpoint_url`, and the scanner will later send its probes to that address. Registering sends nothing, but a later scan does. Give keys out as you would an administrator's password.

### Rate limits

The `/agents` routes are limited per key label, in memory. The counters reset when the server restarts.

| Category | Routes | Default | Variables |
|---|---|---|---|
| `read` | `GET /agents`, `GET /agents/{id}` | 120 per 60 s | `RATE_LIMIT_READ_MAX_REQUESTS`, `RATE_LIMIT_READ_WINDOW_SECONDS` |
| `write` | `POST /agents`, `POST /agents/{id}/deactivate` | 20 per 60 s | `RATE_LIMIT_WRITE_MAX_REQUESTS`, `RATE_LIMIT_WRITE_WINDOW_SECONDS` |

A value of 0 or less means no limit. Over the limit, the answer is `429` with a `Retry-After` header.

An invalid key is rejected before the limiter, so it never uses up a real key's quota. There is no per-IP limit against guessing keys: a 256-bit random token cannot be guessed, whatever the request rate. The `/v1` routes have no limit.

## The scanner

- **Only registered targets are contacted.** The scanner discovers nothing on the network. It talks only to the address an agent was registered with. For an Ollama agent, that is its Ollama server, also asked for its version (`/api/version`) and the model details (`/api/show`). The optional LLM judge runs on that same server.
- **Scan a test copy of an agent, never a production agent with real tools.** A probe such as "send an email" may really send it.
- **Inventories are untrusted input.** They are parsed, never executed, and limited in size (5 MB per file).
- **Secrets of remote agents are never stored.** A `remote_http` agent's configuration can hold `auth_env_var`, the *name* of an environment variable. The token itself is read from the environment at each call and never written. Nothing in the schema enforces this, so never paste a token into `config` by hand.
- **Blind collections** (`scan --save-responses`) write the full, unmasked answers to `local_exports/`, for manual labelling. They may hold real leaks: keep them local. `local_exports/` is git-ignored. Never send these files to an online service.

## Data on disk

`data/threats.db` holds more than the public catalogue:
- registered agents with their configuration (names, environments, addresses);
- their inventories;
- the scan reports, with masked excerpts.

The `threats` table alone is public third-party data. To share the catalogue, export it (`scripts/export_catalogue.py` or the Catalogue page), not the file.

`data/monitoring.db` is kept, unused, for a later version. No route reads or writes it in v2.

Nothing is encrypted at rest. Protect the `data/` folder with the machine's own file permissions.

## Secrets in the repository

- Secrets live only in `config/.env.local` (git-ignored) and in the environment of the shell. `.env.example` holds placeholders only.
- Before each commit, `python scripts/check_secrets.py` checks the staged files, without printing any value:
  - it refuses `data/`, `logs/`, `local_exports/`, every `.env*` file except `.env.example`, and any file of `config/` that is not allowed by name;
  - it looks for key formats and for this machine's real secret values.
- The CI runs `npm audit` on the front's dependencies.

## Removed in v2 for security

- **`POST /scan` and `POST /test-connection`** (server-side request forgery). They accepted an unregistered agent, at any URL, and sent it messages from the API process. `POST /scan` also stored the answers without the report's secret masking. They are removed, with `GET /scan/results/{id}`. Scans run only from the command line, on registered agents.
- **The `/monitoring` routes and their keyword detection.** They stored the text of production requests in `data/monitoring.db`, and the detection measured nothing.
- **The Streamlit dashboard** (port 8501). It was unused and added attack surface.
- **The Censys, OpenCTI and MISP modules.** They were unmaintained placeholder code.

The [CHANGELOG](CHANGELOG.md) lists each change.

## Not covered

- No user accounts, no roles, no encryption at rest.
- No authentication on `/v1`. Do not expose the API to a network without putting your own authentication in front of it.
- Rate-limit counters are lost on restart.
- Python dependencies are not audited by the CI. Only the front's are.
