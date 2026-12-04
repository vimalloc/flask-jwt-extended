set shell := ["bash", "-euo", "pipefail", "-c"]

install:
  uv sync --locked --all-extras --dev

[working-directory('docs')]
build_docs: install
  make clean
  make html
  open _build/html/index.html

[working-directory('docs')]
check_docs: install
  make dummy
  make linkcheck

coverage: install
  uv run coverage run --source flask_jwt_extended -m pytest -qq tests/
  uv run coverage report --fail-under=100 --show-missing

lint: install
  uv run pre-commit run --all-files

run_simple: install
  uv run examples/simple.py

test: install
  uv run pytest

test_flask_2x: install
  uv run --with "Flask<3.0" --with "Werkzeug>=2,<3" pytest

test_flask_21: install
  uv run --with "Flask>=2.1,<2.2" --with "Werkzeug>=2,<3" pytest -W "ignore::DeprecationWarning"

type_check: install
  uv run mypy flask_jwt_extended/ tests/

[default]
check_all: test test_flask_2x test_flask_21 check_docs coverage type_check lint
