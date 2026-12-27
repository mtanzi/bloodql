"""Builds the holder of logins from Vault with a scripted Vault, and runs its scenarios. Needs a C compiler and no lab."""
import os
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCENARIOS = ("held", "none", "shares", "complaints", "renewal", "file")


def main():
    with tempfile.TemporaryDirectory(prefix="bloodql-") as folder:
        program = os.path.join(folder, "held")
        engines = os.path.join(ROOT, "app", "engines")
        built = subprocess.run([os.environ.get("BLOOD_CC", "cc"), "-std=gnu17", "-O1", "-D_GNU_SOURCE", "-pthread", "-I", engines,
                                os.path.join(ROOT, "tools", "vault_held.c"), os.path.join(engines, "lease.c"), "-o", program])
        if built.returncode:
            return 1
        failed = 0
        for scenario in SCENARIOS:
            try:
                failed += subprocess.run([program, scenario], timeout=60).returncode != 0
            except subprocess.TimeoutExpired:
                print(f"VAULT-83 FAIL the scenario {scenario} did not end", flush=True)
                failed += 1
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
