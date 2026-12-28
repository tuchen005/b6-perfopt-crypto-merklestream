"""Verify or initialize an isolated offline-capable Python virtual environment."""
import importlib.util
import sys

REQUIRED = ["cryptography", "pytest", "ruff"]

def main() -> int:
    missing = [pkg for pkg in REQUIRED if importlib.util.find_spec(pkg) is None]
    if missing:
        print(f"Missing packages: {missing}. Install via: pip install -r environment/requirements-lock.txt")
        return 1
    import cryptography
    print(f"ENV OK | Python {sys.version.split()[0]} | cryptography {cryptography.__version__}")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
