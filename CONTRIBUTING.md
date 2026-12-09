# Contributing

Thanks for helping. The bar for changes is simple: CI must stay green, and the eval gate must not
regress.

This project follows the [Code of Conduct](CODE_OF_CONDUCT.md); by participating you agree to it.

## Setup

```bash
make setup    # Python 3.12+, uv
make test     # unit + integration; set SENTINEL_TEST_PG_DSN to include the Postgres tests
make lint     # ruff, ruff format --check, mypy --strict
make eval     # golden-set gate, held-out set, retrieval ablation
```

Everything runs offline with no API keys. `docker compose up -d postgres` gives you a database for
the Postgres tests (`SENTINEL_TEST_PG_DSN=postgresql://sentinel:sentinel@localhost:5432/sentinel`).

## Pull requests

* Keep changes focused; explain the *why* in the description.
* Add or update tests with every behaviour change. Security-relevant changes need a regression test
  (see `tests/unit/test_security_hardening.py` for the style).
* New failure modes become eval cases. Don't edit an existing golden or held-out case to make it
  pass; the held-out set in particular must never be used for tuning.
* If you change prompts, retrieval or the evaluator, include the `make eval` scorecard diff in the
  PR description.

`main` is protected: changes land through pull requests with passing CI.

## Reporting security issues

See [SECURITY.md](SECURITY.md). Please don't open public issues for vulnerabilities.
