"""Reproduce the 0.1.1 zipapp in memory. Never start the agent or access its settings."""
import argparse
from hashlib import sha256
from pathlib import Path
import sys

from agent_artifact import build_agent

EXPECTED = "489f97eecab1235a3a8345621edf5d60e8fbf86df784d9db78f903e719bbc927"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--installed", type=Path, help="Also compare to a local copy of agent.pyz")
    args = parser.parse_args()
    artifact = build_agent()
    digest = sha256(artifact).hexdigest()
    print("0.1.1  SHA-256", digest)
    if digest != EXPECTED:
        sys.exit("Mismatch: the source build differs from the reference.")
    print("OK: source build matches the reference.")
    if args.installed is not None:
        if not args.installed.is_file():
            sys.exit("No readable regular file to compare.")
        with args.installed.open("rb") as stream:
            if stream.read(len(artifact) + 1) != artifact:
                sys.exit("Mismatch: the local file differs from the source build.")
        print("OK: local file matches the source build byte for byte.")


if __name__ == "__main__":
    main()
