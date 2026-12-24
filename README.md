# prompt-contract

Zero-dependency contract testing & security gate for AI agent `SKILL.md`, `AGENTS.md`, `CLAUDE.md`, and `.cursorrules` files.

[![CI](https://github.com/Orcunboyuk/prompt-contract/actions/workflows/ci.yml/badge.svg)](https://github.com/Orcunboyuk/prompt-contract/actions/workflows/ci.yml)
[![Python 3.9+](https://img.shields.io/badge/python-3.9+-blue.svg)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

## Checks
- YAML frontmatter validation (`name`, `description`) on `SKILL.md`.
- Token budget estimates & enforcement (`--max-tokens`).
- Hidden/bidi Unicode & prompt-injection pattern detection.
- Leaked API key / private key detection.
- Contradictory directive checks (e.g. `never commit` vs `always commit`).
- Broken relative Markdown link detection.

## Verified on Real Repos
Audited against real `SKILL.md` files in `skill-router` (154 tokens), `kicad-ci-mcp` (598 tokens), and `bionluk-manager` (1,539 tokens) — all passed with 0 errors.

## Usage
```bash
pip install -e .
prompt-contract ./skills --fail-on-error
prompt-contract SKILL.md --format json
```
