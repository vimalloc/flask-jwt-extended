import re
from pathlib import Path

from setuptools import setup

version_source = Path("flask_jwt_extended/__init__.py").read_text(encoding="utf-8")
version = re.search(r"__version__ = \"(.+)\"", version_source).group(1)
long_description = Path("README.md").read_text(encoding="utf-8")

setup(
    name="Flask-JWT-Extended",
    version=version,
    url="https://github.com/vimalloc/flask-jwt-extended",
    license="MIT",
    author="Lily Acadia Gilbert",
    author_email="lily.gilbert@hey.com",
    description="Extended JWT integration with Flask",
    long_description=long_description,
    long_description_content_type="text/markdown",
    keywords=["flask", "jwt", "json web token"],
    packages=["flask_jwt_extended"],
    package_data={
        "flask_jwt_extended": ["py.typed"],
    },
    zip_safe=False,
    platforms="any",
    install_requires=[
        "Werkzeug>=0.14",  # Needed for SameSite cookie functionality
        "Flask>=2.0,<4.0",
        "PyJWT>=2.11.0,<3.0",
    ],
    extras_require={"asymmetric_crypto": ["cryptography>=3.3.1"]},
    python_requires=">=3.11,<4",
    classifiers=[
        "Development Status :: 5 - Production/Stable",
        "Environment :: Web Environment",
        "Framework :: Flask",
        "Intended Audience :: Developers",
        "License :: OSI Approved :: MIT License",
        "Operating System :: OS Independent",
        "Programming Language :: Python",
        "Programming Language :: Python :: 3",
        "Programming Language :: Python :: 3 :: Only",
        "Programming Language :: Python :: 3.11",
        "Programming Language :: Python :: 3.12",
        "Programming Language :: Python :: 3.13",
        "Programming Language :: Python :: 3.14",
        "Programming Language :: Python :: 3.15",
        "Programming Language :: Python :: Implementation :: CPython",
        "Programming Language :: Python :: Implementation :: PyPy",
        "Topic :: Software Development :: Libraries :: Python Modules",
    ],
)
