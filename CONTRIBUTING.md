# Contributing

Thanks for considering a contribution to ASIF (Agent Security Intelligence Framework).

## Reporting bugs and suggesting features

Use [GitHub Issues](https://github.com/Mavchris/Agent_Security_Framework/issues). Include the command you ran and, for a bug, the output you got and the one you expected. A security issue in ASIF itself goes to a private advisory instead: see [SECURITY.md](SECURITY.md).

## Submitting a pull request

Set up as in [INSTALLATION.md](INSTALLATION.md), from your fork, then:

```bash
git checkout -b feature/my-feature
# make your changes
python -m pytest -q
cd web && npm run lint && npm run typecheck && npm test   # if you touched the front
python scripts/check_secrets.py                            # after git add, before git commit
git push origin feature/my-feature
```

Open a pull request against `main` with a short description of what changed and why. The CI runs the same tests on Linux and Windows, the front checks, and `npm audit`.

## Project rules

These rules hold for every contribution, whether a person or an AI agent writes it. [CLAUDE.md](CLAUDE.md) gives the complete list and the verdict rules.

- **Tests never use the network.** Recorded answers stand in for real services. The few tests that do call a real API are marked `integration` and left out by default (`pytest -m integration` runs them). The test suite works in a temporary folder (`tests/conftest.py`) and never touches `data/` or `logs/`.
- **Every fix comes with a test that fails without it.** Where a document lists something the code defines, such as routes or options, a test checks that the two agree.
- **No secret in the repository.** Keys live in `config/.env.local` (git-ignored) or in the shell's environment. Run `python scripts/check_secrets.py` after staging: it refuses `data/`, `logs/`, `local_exports/`, every `.env*` file except `.env.example`, and any file of `config/` that is not allowed by name. It also looks for key formats and for your machine's real secret values, without printing them.
- **Experiments run on a full copy.** Copy the data folder to a temporary folder (with `core/db_backup.py`), point `ASIF_DATA_DIR` and `ASIF_LOG_DIR` at it, and work from a folder outside the repository. Never run a trial on the real `data/`, even on git-ignored files. Copy `config/.env.local` only if the trial calls the network, and then delete the copy right after.
- **No data is deleted.**
  - A row is marked, or left out of the default view, never removed.
  - Logs are never deleted: a superseded log goes to `logs/archive/`.
  - A script that writes data runs as a dry run by default. With `--apply`, it takes the write lock, makes a backup, and writes a JSON log. A second pass must then change nothing.
  - A value set by hand is never overwritten by a rule.
- **Console output is ASCII only.** Windows consoles without UTF-8 crash on anything else, and a test checks it.
- **Run every command before you document it.** Documentation describes the code as it is.

## Code style

- Match the style of the module you edit. Prefer `logging` to `print()` in new library code. Command-line scripts print.
- SQL uses parameterised placeholders (`?`), never string formatting.
- Keep refactoring and behaviour changes in separate commits.
- Pin new dependencies to an exact version, and check their licence first.

## API keys for local work

Only `/agents` needs a key. To try it locally:

```bash
python scripts/maintenance/create_api_key.py my-label [--expires-in-days N]
python scripts/maintenance/list_api_keys.py
```

The test suite creates its own throwaway keys and does not need one. See [SECURITY.md](SECURITY.md#named-api-keys).

## Known limitations

The README's [Known limitations](README.md#known-limitations) and the Méthode et sources page of the front list what ASIF does not do yet. [ROADMAP.md](ROADMAP.md) lists what is planned.
