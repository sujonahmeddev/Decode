# Install Guide

`brute-scan` is pure Python (3.11+) and needs at most three lightweight
dependencies: `rich`, `typer`, `aiohttp`. It runs identically on Termux,
Linux, macOS and Windows with **zero code edits**.

Pick the section for your platform.

---

## Termux (Android)

```sh
pkg update && pkg upgrade -y
pkg install -y python git
git clone https://github.com/sujonahmeddev/Decode.git
cd Decode/brute-scan
pip install -e .
brute-scan --version
```

Notes for phones:
* `aiohttp` is optional — if the wheel fails to build on ARM, the tool
  falls back to its stdlib backend automatically. You can force it with
  `--backend stdlib`.
* Keep `--concurrency` low (4–8) on mobile data and add `--delay 0.5`.
* Nothing is written outside `--output-dir` (default `./output`), so
  Termux shared storage permissions are not needed.
* For long runs, acquire a wake lock so Android does not sleep the CPU:
  `termux-wake-lock` (stop it later with `termux-wake-unlock`).

---

## Linux (Debian / Ubuntu / Alpine)

Debian/Ubuntu:
```sh
sudo apt update && sudo apt install -y python3 python3-pip python3-venv git
git clone https://github.com/sujonahmeddev/Decode.git
cd Decode/brute-scan
python3 -m venv .venv && . .venv/bin/activate
pip install -e .
brute-scan --version
```

Alpine:
```sh
sudo apk add python3 py3-pip git gcc musl-dev libffi-dev
git clone https://github.com/sujonahmeddev/Decode.git
cd Decode/brute-scan
python3 -m venv .venv && . .venv/bin/activate
pip install -e .
```

Run it in the background on a VPS with `nohup` or `tmux`:
```sh
tmux new -s scan
brute-scan --url https://target.example/login --max-tries 1000000 --resume
```

---

## macOS (Intel + Apple Silicon)

```sh
brew install python@3.12 git        # or use the python.org installer
git clone https://github.com/sujonahmeddev/Decode.git
cd Decode/brute-scan
python3 -m venv .venv && . .venv/bin/activate
pip install -e .
brute-scan --version
```

Apple Silicon note: `aiohttp` ships universal2 wheels, so no Rosetta or
compiler is needed.

---

## Windows 10/11 (PowerShell or CMD)

PowerShell:
```powershell
py -3.11 -m venv .venv
.\.venv\Scripts\Activate.ps1
git clone https://github.com/sujonahmeddev/Decode.git
cd Decode\brute-scan
pip install -e .
brute-scan --version
```

CMD:
```bat
py -3.11 -m venv .venv
.venv\Scripts\activate.bat
git clone https://github.com/sujonahmeddev/Decode.git
cd Decode\brute-scan
pip install -e .
brute-scan --version
```

Windows notes:
* Paths work as-is (`--output-dir .\assess`, `--users-file users.txt`) —
  the tool uses `pathlib` everywhere and never hard-codes separators.
* Ctrl+C saves the checkpoint and exits 0; re-run with `--resume`.
* If PowerShell blocks the activation script, run
  `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned` once, or invoke
  `.\.venv\Scripts\python.exe -m brute_scan ...` directly.

---

## Verifying the install (no target needed)

```sh
brute-scan --version
python -m pytest tests -q          # 35 unit/integration tests
python tests/self_test.py          # full end-to-end protocol vs fixture
```

If `rich` or `aiohttp` are missing, the tool still runs:

| Missing package | Behaviour |
|-----------------|-----------|
| `rich`          | plain ANSI progress lines instead of the live dashboard |
| `aiohttp`       | stdlib `urllib` backend (thread pool) |
| `typer`         | required — it provides the CLI parser |
