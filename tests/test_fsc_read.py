# SPDX-License-Identifier: Apache-2.0
"""FSC read diagnostics with a fake HSFZ connection."""
from contextlib import nullcontext
from unittest.mock import Mock, call

import pytest

from evocode import cli


@pytest.mark.parametrize("session_reply, session_error", [
    ("50 03 01 2B 01 F4", ""),
    ("7F 10 22", "UDS 0x10 negative response: 0x22"),
    ("", "unexpected UDS response to 0x10"),
])
def test_fsc_read_reports_unknown_status_and_session_error(monkeypatch, capsys, session_reply, session_error):
    transport = Mock()
    transport.request.side_effect = [bytes.fromhex(pdu) for pdu in (session_reply, "7F 31 7E", "71 01 0F 1F AB")]
    monkeypatch.setattr(cli, "Hsfz", lambda host: nullcontext(transport))

    assert cli.main(["fsc", "read", "--host", "nbt.invalid", "--appno", "0x0143", "--appno", "0x00A0"]) == 0

    out, err = capsys.readouterr()
    if session_error:
        assert "10 03 failed" in err and session_error in err
    else:
        assert err == ""
    assert "0x0143  read failed (FSC status unknown) / UDS 0x31 negative response: 0x7E" in out
    assert "not present" not in out
    assert "0x00A0  present      ab" in out
    assert transport.request.call_args_list == [
        call(cli.TGT_HU, bytes.fromhex("10 03")),
        call(cli.TGT_HU, bytes.fromhex("31 01 0F 1F 0B 01 43 00 01")),
        call(cli.TGT_HU, bytes.fromhex("31 01 0F 1F 0B 00 A0 00 01")),
    ]
