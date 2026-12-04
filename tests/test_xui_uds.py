"""3x-ui inbounds on a Unix socket (issue #27): `listen` is a path or `@name` and `port` is 0.

Such an inbound holds no TCP or UDP port: KERBEROS reads it like any other, keeps it out of
everything about ports, and never stops the run over it.
"""

import json

import pytest
from helpers import make_app
from hypothesis import given
from hypothesis import strategies as st
from test_xui_flow import CHECK_REPORT, TO_REPORT, last_run

from kerberos.flow import EXIT_OK
from kerberos.panel import xui_model
from kerberos.panel.errors import PanelError
from kerberos.panel.xui_fake import raw_inbound

SOCKETS = ["/dev/shm/uds2023.sock,0666", "/run/xray/xhttp.sock", "@xhttp-in"]
XHTTP = {"network": "xhttp", "security": "none", "xhttpSettings": {"path": "/x", "mode": "auto"}}


def socket_raw(listen="/dev/shm/uds2023.sock,0666", ident=3, port=0):
    raw = raw_inbound(ident, port, "vless", XHTTP, remark="UDS")
    raw.update(listen=listen, settings=json.dumps(raw["settings"]),
               streamSettings=json.dumps(raw["streamSettings"]),
               sniffing=json.dumps(raw["sniffing"]))  # fmt: skip
    return raw


@pytest.mark.parametrize("listen", SOCKETS)
def test_a_socket_inbound_with_port_0_is_read(listen):
    item = xui_model.inbound(socket_raw(listen))
    assert item["port"] == 0 and item["listen"] == listen


def test_a_socket_inbound_holds_no_port():
    reality = raw_inbound(1, 443, "vless", {"network": "tcp", "security": "none"})
    reality.update(settings="{}", streamSettings=json.dumps(reality["streamSettings"]),
                   sniffing="{}")  # fmt: skip
    items = [xui_model.inbound(reality), xui_model.inbound(socket_raw())]
    snap = xui_model.snapshot("3.11.0", items, "203.0.113.50", "vpn-1", {"subPort": 2096})
    ports = snap.open_ports[xui_model.LOCAL]
    assert (0, "tcp") not in ports and (0, "udp") not in ports
    assert (443, "tcp") in ports
    assert snap.panel_info["links"]["ip"] == [1]  # the socket is no link of its own


@given(listen=st.text(max_size=20).filter(lambda s: s.strip()[:1] not in ("/", "@")))
def test_port_0_off_a_socket_still_stops_the_run(listen):
    raw = socket_raw(listen)
    with pytest.raises(PanelError) as err:
        xui_model.inbound(raw)
    assert err.value.code == "bad_response"


@given(listen=st.sampled_from(SOCKETS), port=st.integers(min_value=0, max_value=65535))
def test_any_port_of_a_socket_inbound_is_read(listen, port):
    assert xui_model.inbound(socket_raw(listen, port=port))["port"] == port


@pytest.mark.parametrize("port", [-1, 65536, True, "443"])
def test_a_socket_does_not_excuse_a_broken_port(port):
    with pytest.raises(PanelError):
        xui_model.inbound(socket_raw(port=port))


def with_socket(keys):
    app, term = make_app(keys, panel_kind=None, height=44)
    app.env.xui_transport.inbounds.append(
        raw_inbound(9, 0, "vless", XHTTP, remark="UDS") | {"listen": SOCKETS[0]}
    )
    return app, term


def test_check_runs_through_a_socket_inbound():
    app, _term = with_socket(CHECK_REPORT + ["enter"])
    assert app.run("check") == EXIT_OK
    run = last_run(app)
    ports = next((f for f in run["findings"] if f["checkId"] == "ports.public"), None)
    assert ports is None or "0/tcp" not in ports["evidence"].get("ports", [])


def test_fix_runs_through_a_socket_inbound():
    # «Старт»: no domain, no reserve, Enter fixes all; then the panel's new link and the end
    app, _term = with_socket(TO_REPORT + ["esc", "esc", "enter"] + ["enter"] * 4)
    assert app.run("fix") == EXIT_OK
    run = last_run(app)
    assert run["mode"] == "fix" and run["changes"]
    assert all(c["state"] in ("applied", "confirmed") for c in run["changes"])
