# SPDX-License-Identifier: Apache-2.0
"""ECUReset acknowledgement and reconnect checks on simulated HSFZ frames."""
from io import BytesIO
from struct import pack
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from evocode import cli, consent, hsfz


VIN = "TESTVIN0000000001"
VIN_REPLY = b"\x62\xf1\x90" + VIN.encode()
RESET = bytes.fromhex("00 00 00 04 00 01 F4 63 11 01")
ARGS = ["reset", "--host", "nbt.invalid", "--verify-timeout", "4"]


def _socket(*pdus, source=hsfz.TGT_HU):
    incoming = BytesIO(b"".join(pack(">IHBB", len(pdu) + 2, hsfz.CTRL_DATA, source, hsfz.SRC_TESTER) + pdu
                                for pdu in pdus))
    return Mock(recv=Mock(side_effect=incoming.read))


@pytest.fixture
def connect(monkeypatch):
    connect = Mock()
    clock = 0.0

    def sleep(seconds):
        nonlocal clock
        clock += seconds

    monkeypatch.setattr(cli, "time", SimpleNamespace(monotonic=lambda: clock, sleep=sleep))
    monkeypatch.setattr(hsfz, "time", SimpleNamespace(monotonic=lambda: clock, time=hsfz.time.time))
    monkeypatch.setattr(hsfz.socket, "create_connection", connect)
    monkeypatch.setenv(consent.ENV_VIN, VIN)
    return connect


@pytest.mark.parametrize("preflight", [ConnectionRefusedError(), b"\x7f\x22\x22", b"\x62\xf1\x90WRONG"])
def test_reset_preflight_failure_never_sends_reset(connect, capsys, preflight):
    sock = _socket(preflight) if isinstance(preflight, bytes) else None
    connect.side_effect = [sock or preflight]

    assert cli.main(ARGS) == 2

    assert "ECUReset not sent" in capsys.readouterr().err
    connect.assert_called_once()
    if sock is not None:
        sock.sendall.assert_called_once()
        assert sock.sendall.call_args.args[0].endswith(b"\x22\xf1\x90")


def test_reset_verifies_ack_and_reconnects_without_resending(connect, capsys):
    before = _socket(VIN_REPLY, b"\x51\x01")
    after = _socket(VIN_REPLY)
    connect.side_effect = [before, ConnectionRefusedError(), after]

    assert cli.main(ARGS) == 0

    out, err = capsys.readouterr()
    assert "11 01 sent" in out and "51 01" in out and "VIN matched" in out
    assert not err
    assert [call.args[0] for call in before.sendall.call_args_list].count(RESET) == 1
    after.sendall.assert_called_once()
    assert after.sendall.call_args.args[0].endswith(b"\x22\xf1\x90")


@pytest.mark.parametrize("reply", [[], [b"\x51\x02"], [b"\x51"]])
def test_reset_with_missing_or_unexpected_ack_stays_unconfirmed(connect, capsys, reply):
    connect.side_effect = [_socket(VIN_REPLY, *reply), _socket(VIN_REPLY)]

    assert cli.main(ARGS) == 2

    out, err = capsys.readouterr()
    assert "11 01 sent" in out and "VIN matched" in out
    assert "acknowledgement unconfirmed" in err


def test_reset_rejection_reports_nrc_without_retrying(connect, capsys):
    connect.side_effect = [_socket(VIN_REPLY, b"\x7f\x11\x22")]

    assert cli.main(ARGS) == 2

    out, err = capsys.readouterr()
    assert "11 01 sent" in out and "ECUReset rejected" in err and "0x22" in err
    connect.assert_called_once()


def test_reset_send_failure_is_reported_as_unconfirmed(connect, capsys):
    sock = _socket(VIN_REPLY)
    sock.sendall.side_effect = [None, BrokenPipeError("link lost")]
    connect.return_value = sock

    assert cli.main(ARGS) == 2

    out, err = capsys.readouterr()
    assert "11 01 sent" not in out and "transmission unconfirmed" in err
    connect.assert_called_once()


def test_reset_ack_with_wrong_vin_afterwards_is_not_verified(connect, capsys):
    connect.side_effect = [_socket(VIN_REPLY, b"\x51\x01"), _socket(b"\x62\xf1\x90WRONG")]

    assert cli.main(ARGS) == 2

    out, err = capsys.readouterr()
    assert "51 01" in out and "VIN matched" not in out
    assert "VIN changed" in err


def test_reset_ack_with_no_link_times_out(connect, capsys):
    connect.side_effect = [_socket(VIN_REPLY, b"\x51\x01"), *[ConnectionRefusedError()] * 3]

    assert cli.main(ARGS) == 2

    out, err = capsys.readouterr()
    assert "51 01" in out and "could not be verified within 4s" in err
    assert connect.call_count == 4


def test_reset_reconnect_deadline_includes_pending_frames(connect, capsys):
    after = _socket(b"\x7f\x22\x78", VIN_REPLY)
    read = after.recv.side_effect

    def slow_read(size):
        cli.time.sleep(2)
        return read(size)

    after.recv.side_effect = slow_read
    connect.side_effect = [_socket(VIN_REPLY, b"\x51\x01"), after]

    assert cli.main(ARGS) == 2

    assert "could not be verified within 4s" in capsys.readouterr().err
    assert after.recv.call_count == 2
