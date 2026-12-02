"""Test setup: the app and vendored Rich come from the repository only; every temporary
directory of a run lands in one that goes away when the run ends."""

from __future__ import annotations

import os
import shutil
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
for path in (ROOT / "vendor", ROOT / "src"):
    if str(path) not in sys.path:
        sys.path.insert(0, str(path))

# Each scenario keeps its state in a directory of its own, and the demo fleet makes one more:
# tens of thousands of them, gigabytes, piled up in the system's temporary folder. They all
# go into this one instead, and so do those of subprocesses (TMPDIR).
_BEFORE = os.environ.get("TMPDIR")
TEMP_ROOT = tempfile.mkdtemp(prefix="kerberos-tests-")
tempfile.tempdir = TEMP_ROOT
os.environ["TMPDIR"] = TEMP_ROOT


def pytest_unconfigure(config) -> None:
    tempfile.tempdir = None
    if _BEFORE is None:
        os.environ.pop("TMPDIR", None)
    else:
        os.environ["TMPDIR"] = _BEFORE
    helpers = sys.modules.get("helpers")
    for path in [TEMP_ROOT, *getattr(helpers, "TEMP_DIRS", [])]:
        shutil.rmtree(path, ignore_errors=True)


try:
    from hypothesis import HealthCheck, settings

    settings.register_profile(
        "kerberos", deadline=None, suppress_health_check=[HealthCheck.too_slow], max_examples=200
    )
    settings.load_profile("kerberos")
except ImportError:  # the agent tests on stand VMs run without Hypothesis
    pass
