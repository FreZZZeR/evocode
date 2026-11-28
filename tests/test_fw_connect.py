# SPDX-License-Identifier: Apache-2.0
"""SSH connection setup, without a network connection or the optional SSH dependency."""
from unittest.mock import Mock, call, sentinel

import pytest

from evocode import fw


@pytest.fixture
def mock_paramiko(monkeypatch):
    paramiko = Mock()
    paramiko.AutoAddPolicy.return_value = sentinel.auto_add
    paramiko.RejectPolicy.return_value = sentinel.reject
    monkeypatch.setattr(fw, "_paramiko", lambda: paramiko)
    return paramiko


def test_connect_defaults_keep_auto_add_and_legacy_algorithms(mock_paramiko):
    cli = fw.connect("unit.example")

    assert cli is mock_paramiko.SSHClient.return_value
    cli.load_host_keys.assert_not_called()
    cli.set_missing_host_key_policy.assert_called_once_with(sentinel.auto_add)
    mock_paramiko.RejectPolicy.assert_not_called()
    cli.connect.assert_called_once_with(
        "unit.example", port=22, username="root", password=None, key_filename=None,
        timeout=15.0, allow_agent=True, look_for_keys=True,
        disabled_algorithms={"pubkeys": ["rsa-sha2-512", "rsa-sha2-256"]},
    )
    cli.close.assert_not_called()


def test_connect_loads_known_hosts_and_rejects_before_connect(mock_paramiko):
    cli = fw.connect("unit.example", password="test-password", known_hosts="known_hosts")

    assert mock_paramiko.mock_calls == [
        call.SSHClient(),
        call.SSHClient().load_host_keys("known_hosts"),
        call.RejectPolicy(),
        call.SSHClient().set_missing_host_key_policy(sentinel.reject),
        call.SSHClient().connect(
            "unit.example", port=22, username="root", password="test-password", key_filename=None,
            timeout=15.0, allow_agent=False, look_for_keys=True,
            disabled_algorithms={"pubkeys": ["rsa-sha2-512", "rsa-sha2-256"]},
        ),
    ]
    assert cli is mock_paramiko.SSHClient.return_value


def test_connect_modern_preserves_explicit_options(mock_paramiko):
    cli = fw.connect("unit.example", user="operator", key_filename="unit_key", port=2222,
                     timeout=7.0, modern=True, known_hosts="known_hosts")

    cli.connect.assert_called_once_with(
        "unit.example", port=2222, username="operator", password=None, key_filename="unit_key",
        timeout=7.0, allow_agent=False, look_for_keys=False, disabled_algorithms={},
    )


def test_connect_closes_on_known_hosts_load_failure(mock_paramiko):
    cli = mock_paramiko.SSHClient.return_value
    error = OSError("cannot load known hosts")
    cli.load_host_keys.side_effect = error

    with pytest.raises(OSError) as raised:
        fw.connect("unit.example", password="test-password", known_hosts="known_hosts")

    assert raised.value is error
    cli.connect.assert_not_called()
    cli.set_missing_host_key_policy.assert_not_called()
    cli.close.assert_called_once_with()


@pytest.mark.parametrize("known_hosts", [None, "known_hosts"])
def test_connect_closes_on_authentication_failure(mock_paramiko, known_hosts):
    cli = mock_paramiko.SSHClient.return_value
    error = RuntimeError("authentication failed")
    cli.connect.side_effect = error

    with pytest.raises(RuntimeError) as raised:
        fw.connect("unit.example", password="test-password", known_hosts=known_hosts)

    assert raised.value is error
    cli.close.assert_called_once_with()
