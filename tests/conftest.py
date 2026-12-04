"""Test setup: the app and vendored Rich come from the repository only; every temporary
directory of a run lands in one that goes away when the run ends."""

from __future__ import annotations

import os
import shutil
import sys
import tempfile
from pathlib import Path

import pytest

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


def pytest_configure(config) -> None:
    config.addinivalue_line(
        "markers", "xui_session: the 3x-ui session cookie is kept between runs (K51)"
    )


@pytest.fixture(autouse=True)
def _no_saved_xui_session(request, monkeypatch):
    """Scenarios written before K51 sign in to 3x-ui with the password in every run; the
    tests of the saved session (marked `xui_session`) keep the cookie, as a real run does."""
    if request.node.get_closest_marker("xui_session") is not None:
        return
    try:
        import kerberos.screens.panel as panel_screen
    except ImportError:  # the agent tests on stand VMs have no app
        return
    monkeypatch.setattr(panel_screen, "SESSION_HOURS", 0)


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
