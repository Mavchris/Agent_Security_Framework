# Contributing

Thanks for considering a contribution to ASIF (Agent Security Intelligence Framework).

## Reporting bugs / suggesting features

Use [GitHub Issues](https://github.com/Mavchris/Agent_Security_Framework/issues). Include the command you ran and, for bugs, the actual vs. expected output.

## Submitting a pull request

```bash
git clone https://github.com/YOUR_FORK/Agent_Security_Framework.git
cd Agent_Security_Framework
python -m venv .venv && source .venv/Scripts/activate  # or .venv\Scripts\Activate.ps1 on Windows
pip install -r requirements.txt
git checkout -b feature/my-feature
# note: requirements.txt pins pyarrow differently per platform - see below
# make your changes
pip install pytest  # not currently pinned in requirements.txt
python -m pytest tests/
git push origin feature/my-feature
```

Open a pull request against `main` with a short description of what changed and why.

If your change touches agent registration/scanning, production monitoring, or the 4 `/monitoring/*` API endpoints, you'll need a named API key to exercise it locally: `python scripts/maintenance/create_api_key.py my-label` (add `--expires-in-days N` for a key that expires automatically; `python scripts/maintenance/list_api_keys.py` shows every key's label/status without ever printing the key itself - see [SECURITY.md](SECURITY.md#authentication-named-api-keys)). The test suite doesn't need this — it creates and cleans up its own throwaway keys.

## Code style

- Match the existing style of the module you're editing rather than introducing a new one (the codebase currently mixes `print()`-based and `logging`-based modules — prefer `logging` in new code).
- Keep functions focused; several existing functions (e.g. `pipeline/process.py`'s `run_pipeline()`) are known to do too much at once and are on the cleanup list rather than a pattern to copy.
- SQL queries must use parameterized placeholders (`?`), never string interpolation — this is consistently followed today and should stay that way.

## Commit hygiene

Never commit a change you know breaks a test without fixing it in the same commit (or the test, if the test itself is what's wrong). "Note: this leaves X failing" in a commit message is not a substitute for fixing X — it just means the breakage sits there until someone else finds it and has to re-diagnose what you already knew.

Periodically test `pip install -r requirements.txt` into a genuinely fresh virtualenv, not just `pip install`'d incrementally into whatever env you already have configured. This repo's `streamlit` pin sat silently broken (too old for `st.container(key=...)`, already in use) because nobody's environment ever actually re-resolved it from a cold `requirements.txt` install - it kept "working" purely because the installed version had drifted ahead of the pin without anyone noticing. A pin nobody re-tests from scratch is a pin nobody can trust.

### Platform note: `pyarrow` install differs on macOS/Linux vs. Windows

`requirements.txt` pins `pyarrow` per platform via an environment marker instead of a single version, for two unrelated reasons:

- **Windows** stays on `pyarrow==15.0.0` because a newer release's native `_compute` extension got flagged by this project's dev machine's Application Control (WDAC) policy - 15.0.0 is simply a build that's confirmed to import cleanly there, not a version the dashboard actually needs for any Arrow feature.
- **macOS/Linux** float on `pyarrow>=18.0.0` instead, because 15.0.0 predates pyarrow's Python 3.13 wheels entirely (its own release, and every one before 18.0.0, never got cp313 wheels added retroactively) - installing it on Python 3.13 there falls back to a from-source build, which fails on missing `pkg_resources` (`setuptools` isn't preinstalled in venvs since Python 3.12). 18.0.0 (2024-10-28) is the first release with cp313 wheels for those platforms; there's no Windows-style DLL-blocking constraint on macOS/Linux, so there's no reason to match the Windows pin exactly there.

If `pip install -r requirements.txt` ever needs a source build of `pyarrow` on your platform, that's the symptom of this same gap re-appearing (e.g. a future Python version pyarrow hasn't shipped wheels for yet) - don't just widen the pin blindly; check PyPI for the first release with wheels for your Python version and platform, the same way this one was resolved. Do not collapse the two `pyarrow` lines back into one - they're pinned for unrelated reasons and "fixing" one platform's line to match the other's will likely break it again.

## Known limitations worth knowing before you dig in

See the [Known Limitations](README.md#known-limitations) section of the README — it's an honest, current list (test coverage, automation track record, unwired scrapers) rather than something scattered across issues.
