# Contributing to NetPulse UXI

Thank you for your interest in contributing to **NetPulse UXI**!

## Development Setup

```bash
git clone https://github.com/maxiaoleking/netpulse-uxi.git
cd netpulse-uxi
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

## Running Tests

```bash
PYTHONPATH=. python3 -m unittest discover -s tests -v
node --check netpulse/web/app.js
```

## Design Principles

1. **Zero-dependency Agent**: Keep `netpulse/agent/` and `netpulse/common/` strictly pure Python stdlib so edge probes run on any Raspberry Pi or Linux box without `pip`.
2. **Deterministic Rules First, AI Explains**: All threshold verdicts and `E1..En` evidence items belong in code (`rca.py` / `fusion.py`); LLMs only correlate and explain verified evidence.
3. **Bounded Resources**: Never introduce unbounded SQLite tables or runaway background threads.
4. **Defensive Only**: Network discovery & auditing modules must stay strictly read-only / non-disruptive and troubleshooting-focused.
