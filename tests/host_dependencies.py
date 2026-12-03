"""Pinned SDK host-test dependencies. Never downloads or opens a device."""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess

ROOT = Path(__file__).resolve().parents[1]


def sdk():
    value = os.environ.get("IDF_PATH")
    if not value:
        raise SystemExit("Set IDF_PATH by sourcing ESP-IDF v5.5.5 export.sh.")
    path = Path(value).resolve()
    try:
        version = subprocess.check_output(
            ["git", "-C", str(path), "describe", "--tags", "--exact-match"],
            stderr=subprocess.DEVNULL, text=True).strip()
    except (OSError, subprocess.CalledProcessError):
        raise SystemExit("IDF_PATH must identify the pinned ESP-IDF v5.5.5 checkout.")
    if version != "v5.5.5" or not (path / "components/mbedtls/mbedtls/include/mbedtls/sha256.h").is_file():
        raise SystemExit("ESP-IDF v5.5.5 and its initialized mbedTLS submodule are required.")
    if not shutil.which("cc"):
        raise SystemExit("Host C compiler cc is required; do not use the RISC-V compiler.")
    return path


def build_directory(value=None):
    return Path(value or os.environ.get("KEYVALET_MBEDTLS_BUILD") or
                ROOT / "build-host-mbedtls").resolve()


def libraries(*names, directory=None):
    path = build_directory(directory)
    source = sdk() / "components/mbedtls/mbedtls"
    cache = path / "CMakeCache.txt"
    if not cache.is_file() or f"CMAKE_HOME_DIRECTORY:INTERNAL={source}" not in cache.read_text():
        raise SystemExit(f"Host mbedTLS must be built from the pinned SDK. Run: "
                         f"python tests/host_dependencies.py --build --mbedtls-build '{path}'")
    if "CMAKE_POSITION_INDEPENDENT_CODE:UNINITIALIZED=ON" not in cache.read_text() and \
       "CMAKE_POSITION_INDEPENDENT_CODE:BOOL=ON" not in cache.read_text():
        raise SystemExit("Host mbedTLS must use CMAKE_POSITION_INDEPENDENT_CODE=ON.")
    paths = [path / "library" / f"lib{name}.a" for name in names]
    if not all(p.is_file() for p in paths):
        raise SystemExit(f"Missing host mbedTLS archives; run python tests/host_dependencies.py "
                         f"--build --mbedtls-build '{path}'")
    return [str(p) for p in paths]


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mbedtls-build", type=Path)
    parser.add_argument("--build", action="store_true", help="build only installed pinned SDK sources")
    args = parser.parse_args()
    path = build_directory(args.mbedtls_build)
    source = sdk() / "components/mbedtls/mbedtls"
    if args.build:
        if not shutil.which("cmake"):
            parser.error("CMake is required")
        subprocess.run(["cmake", "-S", str(source), "-B", str(path),
                        "-DENABLE_TESTING=OFF", "-DENABLE_PROGRAMS=OFF",
                        "-DCMAKE_POSITION_INDEPENDENT_CODE=ON", "-DCMAKE_C_COMPILER=cc"], check=True)
        subprocess.run(["cmake", "--build", str(path), "--parallel", "2"], check=True)
    print(json.dumps({"sdk": str(source), "libraries": libraries("mbedx509", "mbedcrypto", directory=path)}, indent=2))
