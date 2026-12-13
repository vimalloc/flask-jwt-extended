import argparse
import tomllib
from email.parser import BytesParser
from pathlib import Path
from tarfile import open as open_tar
from zipfile import ZipFile


def check_metadata(path, content, expected):
    metadata = BytesParser().parsebytes(content)
    for key, value in expected.items():
        actual = metadata[key]
        if key == "Requires-Python" and actual is not None:
            actual = actual.replace(" ", "")
        if actual != value:
            raise SystemExit(
                f"{path.name} has {key} {metadata[key]!r}, expected {value!r}"
            )


def check_files(path, members, *required):
    missing = set(required).difference(members)
    if missing:
        raise SystemExit(f"{path.name} is missing {', '.join(sorted(missing))}")


def main():
    parser = argparse.ArgumentParser(description="Verify the built wheel and sdist.")
    parser.add_argument("directory", type=Path)
    parser.add_argument("--tag", default="")
    args = parser.parse_args()

    with Path("pyproject.toml").open("rb") as config:
        project = tomllib.load(config)["project"]
    version = project["version"]
    if args.tag and args.tag != version:
        raise SystemExit(f"Release tag {args.tag!r} does not match version {version!r}")

    stem = f"flask_jwt_extended-{version}"
    wheel = args.directory / f"{stem}-py3-none-any.whl"
    sdist = args.directory / f"{stem}.tar.gz"
    distributions = set(args.directory.iterdir()) - {args.directory / ".gitignore"}
    if distributions != {wheel, sdist}:
        raise SystemExit(
            f"Expected only {wheel.name} and {sdist.name} in {args.directory}"
        )

    expected_metadata = {
        "Name": project["name"],
        "Version": version,
        "Requires-Python": project["requires-python"].replace(" ", ""),
        "License-Expression": project["license"],
        "License-File": "LICENSE",
    }
    typing_marker = "flask_jwt_extended/py.typed"
    dist_info = f"{stem}.dist-info"
    with ZipFile(wheel) as archive:
        check_files(
            wheel, archive.namelist(), typing_marker, f"{dist_info}/licenses/LICENSE"
        )
        check_metadata(wheel, archive.read(f"{dist_info}/METADATA"), expected_metadata)
        wheel_metadata = BytesParser().parsebytes(archive.read(f"{dist_info}/WHEEL"))
        if wheel_metadata.get_all("Tag") != ["py3-none-any"]:
            raise SystemExit(f"{wheel.name} must declare the py3-none-any tag")

    with open_tar(sdist, "r:gz") as archive:
        check_files(
            sdist, archive.getnames(), f"{stem}/LICENSE", f"{stem}/{typing_marker}"
        )
        metadata_file = archive.extractfile(f"{stem}/PKG-INFO")
        if metadata_file is None:
            raise SystemExit(f"{sdist.name} is missing readable PKG-INFO")
        with metadata_file:
            check_metadata(sdist, metadata_file.read(), expected_metadata)


if __name__ == "__main__":
    main()
