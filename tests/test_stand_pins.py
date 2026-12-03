"""The stand scenario installs the same 3x-ui release KERBEROS pins (tech.md §7.6): only the
agent reaches a stand VM, so the scenario keeps its own copy of the pin."""

import importlib.util
from pathlib import Path

from kerberos.fixes import xui_reserve


def test_the_stand_installs_the_release_kerberos_pins():
    path = Path(__file__).parent / "stand" / "scenario.py"
    spec = importlib.util.spec_from_file_location("stand_scenario", path)
    scenario = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(scenario)
    assert scenario.XUI_RELEASE == xui_reserve.RELEASE
    assert scenario.XUI_SHA256 == xui_reserve.RELEASE_SHA256
