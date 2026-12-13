# Flask-JWT-Extended

### Features

Flask-JWT-Extended not only adds support for using JSON Web Tokens (JWT) to Flask for protecting routes, but also many helpful (and **optional**) features built in to make working with JSON Web Tokens easier. These include:

-   Adding custom claims to JSON Web Tokens
-   Automatic user loading (`current_user`).
-   Custom claims validation on received tokens
-   [Refresh tokens](https://auth0.com/blog/refresh-tokens-what-are-they-and-when-to-use-them/)
-   First class support for fresh tokens for making sensitive changes.
-   Token revoking/blocklisting
-   Storing tokens in cookies and CSRF protection

### Usage

[View the documentation online](https://flask-jwt-extended.readthedocs.io/en/stable/)

### Upgrading from 3.x.x to 4.0.0

[View the changes](https://flask-jwt-extended.readthedocs.io/en/stable/v4_upgrade_guide/)

### Changelog

You can view the changelog [here](https://github.com/vimalloc/flask-jwt-extended/releases).
This project follows [semantic versioning](https://semver.org/).

### Chatting

Come chat with the community or ask questions at https://discord.gg/EJBsbFd

### Contributing

Install the locked development dependencies and Git hooks before making changes.

```bash
uv sync --locked --all-extras
uv run pre-commit install
```

Run `uv run just` for the full set of checks, including unit tests, the
required 100% coverage, documentation, type checking, and linting.
Use `uv run just --list` to see the available checks and `uv run just test`
to run the unit tests with the project's Python interpreter.

Run `uv run just build_docs` to build the HTML documentation with warnings
treated as errors, then open `docs/_build/html/index.html`. Run
`uv run just check_docs_links` to check external links separately.

`pyproject.toml` defines dependency ranges, `uv.lock` records resolved versions,
and `justfile` defines contributor checks, including the Flask compatibility tests.

### Publishing to PyPI

Before publishing, verify that the `Flask-JWT-Extended` project has a
GitHub Trusted Publisher with these settings. [PyPI setup guide](https://docs.pypi.org/trusted-publishers/adding-a-publisher/)

| Setting | Value |
| --- | --- |
| Owner | `vimalloc` |
| Repository | `flask-jwt-extended` |
| Workflow filename | `publish_flask_jwt_extended.yml` |
| Environment | `pypi` |

Set the version in `pyproject.toml` and run `uv lock` before pushing the
matching version tag to the upstream repository. CI tests both the wheel and
source distribution before publishing them with attestations. [Release workflow](.github/workflows/publish_flask_jwt_extended.yml)

After publishing, open the release's **Security** tab on PyPI. Check that the
wheel and source distribution each have an attestation that identifies
`vimalloc/flask-jwt-extended` and the commit referenced by the release tag. [PyPI provenance guide](https://docs.pypi.org/using-pypi/package-security/provenance/)
