# Contributing to PRC

## Development Setup

```bash
git clone <repo>
cd PRC
pip install -e ".[dev]"
```

## Running Tests

```bash
pytest tests/ -v --cov=prc
```

## Code Style

We use `ruff` for linting and formatting:

```bash
ruff check src/ tests/
ruff format src/ tests/
```

## Type Checking

```bash
mypy src/prc/
```

## Pull Requests

- Keep changes focused (one feature/fix per PR)
- Add tests for new functionality
- Update README if the public API changes
- All tests, lint, and type checks must pass

## Security

- Never commit private keys or secrets
- Use `.gitignore` for key files
- Report security issues privately
