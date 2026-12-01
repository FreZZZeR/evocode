# SPDX-License-Identifier: Apache-2.0
"""FSC read diagnostics with a fake HSFZ connection."""
import json
import struct
from contextlib import nullcontext
from io import BytesIO
from unittest.mock import Mock, call

import pytest

from evocode import cli, hsfz


ARGS = ["fsc", "read", "--host", "nbt.invalid", "--appno", "0x0143"]


@pytest.fixture
def transport(monkeypatch):
    mock = Mock()
    monkeypatch.setattr(cli, "Hsfz", lambda host: nullcontext(mock))
    return mock


def test_fsc_read_uses_swt_session_and_keeps_reading_after_nrc(transport, capsys):
    transport.request.side_effect = [bytes.fromhex(pdu) for pdu in
                                     ("50 03", "50 42", "7F 31 7E", "71 01 0F 1F 0B 00 AB", "50 01")]

    assert cli.main(ARGS + ["--appno", "0x00A0"]) == 0

    out, err = capsys.readouterr()
    assert err == ""
    assert "0x0143  read failed (FSC status unknown) / UDS 0x31 negative response: 0x7E" in out
    assert "not present" not in out
    assert "0x00A0  present      0b00ab" in out
    assert transport.request.call_args_list == [call(cli.TGT_HU, bytes.fromhex(pdu)) for pdu in (
        "10 03", "10 42", "31 01 0F 1F 0B 01 43 00 01", "31 01 0F 1F 0B 00 A0 00 01", "10 01")]


@pytest.mark.parametrize("responses, requests, error", [
    (("7F 10 22",), ("10 03",), "10 03 failed"),
    (("50 03", "7F 10 33", "50 01"), ("10 03", "10 42", "10 01"), "10 42 failed"),
    (("50 03", "50 41", "50 01"), ("10 03", "10 42", "10 01"), "unexpected session echo"),
])
def test_fsc_read_reports_session_failure_before_reading(transport, capsys, responses, requests, error):
    transport.request.side_effect = [bytes.fromhex(pdu) for pdu in responses]

    assert cli.main(ARGS) == 2

    assert error in capsys.readouterr().err
    assert transport.request.call_args_list == [call(cli.TGT_HU, bytes.fromhex(pdu)) for pdu in requests]


def test_fsc_read_falls_back_when_swt_session_is_unsupported(transport, capsys):
    transport.request.side_effect = [bytes.fromhex(pdu) for pdu in
                                     ("50 03", "7F 10 12", "71 01 0F 1F 0B 00 AB", "50 01")]

    assert cli.main(ARGS) == 0

    out, err = capsys.readouterr()
    assert "0x0143  present" in out
    assert "10 42 failed" in err and "0x12" in err and "0x03" in err
    assert transport.request.call_args_list == [call(cli.TGT_HU, bytes.fromhex(pdu)) for pdu in (
        "10 03", "10 42", "31 01 0F 1F 0B 01 43 00 01", "10 01")]


@pytest.mark.parametrize("reply, result", [
    ("71 01 0F 1F 0B F6", "not present / GetFSC RoutineStatus 0xF6"),
    ("71 01 0F 1F 0B FD AB", "read failed (FSC status unknown) / GetFSC RoutineStatus 0xFD"),
    ("71 01 0F 1F 0B", "read failed (FSC status unknown) / invalid GetFSC response"),
    ("71 01 0F 1F 09 00 AB", "read failed (FSC status unknown) / invalid GetFSC response"),
    ("71 01 0F 1F 0B 00", "read failed (FSC status unknown) / GetFSC returned no FSC data"),
])
def test_fsc_read_checks_routine_status_and_response_shape(transport, capsys, reply, result):
    transport.request.side_effect = [bytes.fromhex(pdu) for pdu in ("50 03", "50 42", reply, "50 01")]

    assert cli.main(ARGS) == 0

    out, err = capsys.readouterr()
    assert "0x0143  " + result in out
    assert "0x0143  present" not in out
    assert not err
    assert transport.request.call_args_list[-1] == call(cli.TGT_HU, b"\x10\x01")


def test_fsc_read_reports_cleanup_failure_separately(transport, capsys):
    transport.request.side_effect = [bytes.fromhex(pdu) for pdu in
                                     ("50 03", "50 42", "71 01 0F 1F 0B 00 AB", "7F 10 22")]

    assert cli.main(ARGS) == 2

    out, err = capsys.readouterr()
    assert "0x0143  present" in out and "10 01 failed" in err


def test_fsc_trace_includes_pending_and_redacts_tokens(monkeypatch, tmp_path, capsys):
    private_bytes = b"synthetic-VIN-and-FSC-token".ljust(188, b"-")
    replies = [
        (hsfz.CTRL_ACK, b"\x63\xf4" + private_bytes),
        (hsfz.CTRL_DATA, bytes.fromhex("F4 63 10 03")),
        (hsfz.CTRL_DATA, bytes.fromhex("63 F4 7F 10 78")),
        (hsfz.CTRL_DATA, bytes.fromhex("63 F4 50 03 01 2B 01 F4")),
        (hsfz.CTRL_DATA, bytes.fromhex("63 F4 7F 10 78")),
        (hsfz.CTRL_DATA, bytes.fromhex("63 F4 50 42 01 2B 01 F4")),
        (hsfz.CTRL_DATA, bytes.fromhex("63 F4 71 01 0F 1F 0B 00") + private_bytes),
        (hsfz.CTRL_DATA, bytes.fromhex("63 F4 7F 10 78")),
        (hsfz.CTRL_DATA, bytes.fromhex("63 F4 50 01")),
    ]
    wire = BytesIO(b"".join(struct.pack(">IH", len(body), ctrl) + body for ctrl, body in replies))
    sock = Mock(recv=wire.read)
    monkeypatch.setattr(hsfz.socket, "create_connection", Mock(return_value=sock))
    path = tmp_path / "fsc.jsonl"

    assert cli.main(ARGS + ["--trace", str(path)]) == 0
    assert "0x0143  present" in capsys.readouterr().out

    contents = path.read_text()
    events = [json.loads(line) for line in contents.splitlines()]
    assert [(e["direction"], e["uds"], e.get("nrc")) for e in events] == [
        ("tx", "10 03", None),
        ("rx", "7F 10 78", "0x78"),
        ("rx", "50 03 01 2B 01 F4", None),
        ("tx", "10 42", None),
        ("rx", "7F 10 78", "0x78"),
        ("rx", "50 42 01 2B 01 F4", None),
        ("tx", "31 01 0F 1F 0B 01 43 00 01", None),
        ("rx", "71 01 0F 1F 0B 00", None),
        ("tx", "10 01", None),
        ("rx", "7F 10 78", "0x78"),
        ("rx", "50 01", None),
    ]
    assert events[0]["source"] == events[1]["target"] == "0xF4"
    assert events[0]["target"] == events[1]["source"] == "0x63"
    timings = [e["elapsed_ms"] for e in events]
    assert 0 <= timings[0] and timings == sorted(timings)
    token_event = next(e for e in events if e["uds"] == "71 01 0F 1F 0B 00")
    assert token_event["redacted"] and token_event["byte_count"] == 6 + len(private_bytes)
    assert private_bytes.decode() not in contents and private_bytes.hex(" ").upper() not in contents
    assert "nbt.invalid" not in contents


def test_fsc_trace_refuses_to_overwrite_existing_file(monkeypatch, tmp_path, capsys):
    connect = Mock()
    monkeypatch.setattr(cli, "Hsfz", connect)
    path = tmp_path / "existing.jsonl"
    path.write_text("existing trace\n")

    assert cli.main(["fsc", "read", "--host", "nbt.invalid", "--appno", "0x0143",
                     "--trace", str(path)]) == 2
    assert "cannot create FSC trace" in capsys.readouterr().err
    assert path.read_text() == "existing trace\n"
    connect.assert_not_called()
