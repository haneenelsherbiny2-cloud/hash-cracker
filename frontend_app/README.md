# Hash Cracker — Member 4: CLI + Flask UI

Educational application shell for authorized, offline password-hash testing. This folder was empty when inspected. The integrated copy includes the hash identification, dictionary, and brute-force modules from the team archive. The original archives are left untouched.

## Architecture

- `main.py` selects the CLI or web interface.
- `cli.py` handles command line and beginner-friendly interactive input.
- `app.py` provides the Flask dashboard, background job handling, result pages, and session history.
- `services.py` contains the validation and dispatch shared by both interfaces.
- `core/engine_adapter.py` is the registration boundary for real teammate engines.
- `templates/`, `static/` contain the responsive web UI.
- `tests/` covers validation, CLI, Flask, and the adapter boundary.

## Team responsibilities and integration state

- Menna — hash identification: connected through the team hash identifier. MD5 and NTLM both use 32 hexadecimal characters, so shape alone cannot distinguish them.
- Haneen — dictionary engine: connected to the team dictionary engine (sequential mode).
- Mariam — brute force engine: connected to the team brute-force engine.
- Manar — SQLite and audit logging: not present; current history is a temporary, in-memory session list without hashes or recovered values.
- Sara — receives and validates CLI/web input, dispatches to adapters, and presents status/results/errors.

The teammate interface contract is: register a function with `register_engine("dictionary", callable)` or `register_engine("brute_force", callable)`. The callable accepts a dictionary containing `target_hash`, `algorithm`, `attack_method`, and method-specific settings. It returns a dictionary with `status` (`Recovered`, `Not Found`, or `Error`), `attempts`, `elapsed_time`, `algorithm`, `attack_method`, and `recovered_value` (only when actually recovered). Optional fields are `message`, `progress`, `workers`, `throughput`, and `error`. This is an adapter contract, not a claim that the teammate engines are already integrated.

## Requirements and installation

Python 3.10 or later is recommended.

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

## Run the CLI

Interactive mode:

```powershell
python main.py cli
```

Help and configured run:

```powershell
python main.py cli --help
python main.py cli run --hash 5d41402abc4b2a76b9719d911017c592 --algorithm MD5 --attack dictionary --wordlist sample.txt
python main.py cli run --hash 5d41402abc4b2a76b9719d911017c592 --algorithm MD5 --attack brute_force --charset lowercase --min-length 1 --max-length 3
```

Dictionary files must be placed in `data/wordlists/`; the app refuses paths outside this directory. Valid requests run the selected team engine and return its normalized result. Meaningful exit codes: `0` for completed `Recovered`/`Not Found`, `2` for invalid input, and `3` for unavailable/error status.

## Run Flask

```powershell
python main.py web
```

Open `http://127.0.0.1:5000`. Debug mode is disabled. Jobs run in a small thread pool, with status polling in the results page. Session history is not persistent and disappears when the process stops; Member 5's database adapter can replace it.

For a deployed environment, set a private `HASH_CRACKER_SECRET_KEY` environment variable. The app listens on loopback by default and is intended as a local classroom demo.

## Tests

```powershell
python -m pytest
```

The adapter integration test registers a small test-only callable to verify dispatch and result normalization. It does not represent a real cracking engine. The other tests use Flask's test client and validation/CLI boundaries.

## How the pieces work

1. CLI arguments or a Flask form are passed to `parse_user_input()`.
2. That shared function checks digest format, algorithm, method, wordlist location/readability, or bounded brute-force settings.
3. The CLI runs the service directly. Flask submits the same service to a background worker so page requests remain responsive.
4. `start_audit()` calls only a registered teammate engine and normalizes its response. Missing engines are labeled unavailable; exceptions are shown as a short safe message.
5. The result is shown in the terminal or result page. History keeps temporary metadata only.

## Demonstrating Sara's part

Show the interactive CLI, then its help output. Open the Flask dashboard, submit a known-format classroom hash, and show input validation plus the explicit `Engine Unavailable` status while teammate engines are absent. Run a valid demonstration to see the connected engine attempt count and status. For example, an MD5-shaped demo input is 32 hexadecimal characters; this format check does not prove the selected algorithm is correct.

## Common issues and limitations

- `ModuleNotFoundError: flask` or `pytest`: activate the virtual environment and install `requirements.txt`.
- Wordlist error: put a UTF-8 text file under `data/wordlists/` and submit only its filename.
- Engine unavailable: the corresponding teammate must supply and register the callable described above.
- History is temporary until a database module is available.
- Threaded task records are intended for a single-process classroom demo. Restarting the app clears tasks; they are not shared across multiple server processes.
- Brute-force maximum length is capped at 6, and the UI starts with a small example range. Actual runtime depends on the connected engine and chosen charset.

## Authorized use

Use only for offline educational testing of hashes you own or are explicitly authorized to test. The app does not connect to external services. Do not test other people's credentials or systems. Avoid placing real recovered secrets in screenshots or demonstrations.
