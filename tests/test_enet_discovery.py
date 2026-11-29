# SPDX-License-Identifier: Apache-2.0
"""Offline checks for ENET discovery and the full SVK listing."""
from contextlib import nullcontext
from unittest.mock import Mock, call

from evocode import cli, hsfz


def test_discover_uses_bound_interface_and_reports_roles_without_vin(monkeypatch, capsys):
    header = bytes.fromhex("00 00 00 00 00 11")
    sock = Mock()
    sock.recvfrom.side_effect = [
        (header + b"DIAGADR10BMWVINTESTVIN0000000001", ("169.254.1.2", 6811)),
        (header + b"DIAGADR63", ("169.254.1.3", 6811)),
        (header + b"DIAGADRAB", ("169.254.1.4", 6811)),
        (header + b"DIAGADR??", ("169.254.1.5", 6811)),
        hsfz.socket.timeout(),
    ]
    monkeypatch.setattr(hsfz.socket, "socket", lambda *args: nullcontext(sock))

    assert cli.main(["discover", "--bind-ip", "169.254.1.1", "--timeout", "2"]) == 0
    sock.bind.assert_called_once_with(("169.254.1.1", 0))
    sock.sendto.assert_called_once_with(header, ("169.254.255.255", 6811))
    assert capsys.readouterr().out.splitlines() == [
        "169.254.1.2  DIAGADR 0x10  FEM/ZGW gateway",
        "169.254.1.3  DIAGADR 0x63  head unit",
        "169.254.1.4  DIAGADR 0xAB  unknown role",
        "169.254.1.5  DIAGADR ?  unknown role",
    ]


def test_discover_empty_segment(monkeypatch, capsys):
    sock = Mock()
    sock.recvfrom.side_effect = hsfz.socket.timeout()
    monkeypatch.setattr(hsfz.socket, "socket", lambda *args: nullcontext(sock))

    assert cli.main(["discover", "--bind-ip", "169.254.1.1"]) == 1
    assert "No HSFZ endpoints answered" in capsys.readouterr().err


def test_identify_keeps_summary_and_lists_all_svk_entries(monkeypatch, capsys):
    transport = Mock()
    transport.request.side_effect = [
        bytes.fromhex("62 f1 90") + b"TESTVIN0000000001",
        bytes.fromhex(
            "62 f1 01 02 01 00 06 "           # response and SVK header
            "01 00001234 010203 "            # HWEL
            "06 00001FFD 061002 "            # BTLD (selected)
            "06 00001FFE 061002 "            # BTLD (additional)
            "05 00001EF6 061F0E "            # CAFD
            "08 0000271A 061002 "            # SWFL
            "99 00000042 000100"             # unknown SVK class
        ),
    ]
    monkeypatch.setattr(cli, "Hsfz", lambda host: nullcontext(transport))

    assert cli.main(["identify", "--host", "nbt.invalid"]) == 0
    assert transport.request.call_args_list == [call(0x63, b"\x22\xf1\x90"), call(0x63, b"\x22\xf1\x01")]
    assert capsys.readouterr().out.splitlines() == [
        "VIN : TESTVIN0000000001",
        "BTLD: BTLD-00001FFD-006.016.002",
        "CAFD: CAFD-00001EF6-006.031.014",
        "SVK : version=2 prog_dep_checked=1",
        "HWEL: HWEL-00001234-001.002.003",
        "BTLD: BTLD-00001FFE-006.016.002",
        "SWFL: SWFL-0000271A-006.016.002",
        "C99: C99-00000042-000.001.000",
    ]
