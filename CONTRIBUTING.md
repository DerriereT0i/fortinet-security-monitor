# Contributing

Thanks for your interest! Bug reports, ideas and pull requests are welcome.
New here? Look for issues labelled *good first issue*, and read the [code of conduct](CODE_OF_CONDUCT.md).

- **Issues**: describe what you expected, what happened, and the relevant log lines.
  Never paste a webhook URL, API key or anything from your own network configuration.
- **Pull requests**: keep them small and focused, add or update a test in `tests/`,
  and make sure `ruff check .`, `mypy` and `pytest --cov` pass (`pip install -r requirements-dev.txt`).
  Test coverage must stay above the minimum set in `pyproject.toml`.
- **Dependencies**: CI, the scheduled workflow and the Docker image install from the
  hash-pinned files in `requirements/`. After changing `requirements.txt`, `requirements-dev.txt`
  or a `requirements/*.in` file, regenerate the matching `.txt` with the command written at its top
  (`uv pip compile ... --generate-hashes`).
- **Test data** must be fictitious (for example `CVE-2099-0001`, `https://example.invalid`).

By contributing, you agree that your contribution is licensed under the [MIT License](LICENSE).
