from __future__ import annotations

from tiviss_client.cli import main


def test_doctor_reports_offline_state(tmp_path, capsys):
    assert main(["--state-dir", str(tmp_path), "doctor", "--root", str(tmp_path)]) == 0
    out = capsys.readouterr().out
    assert "state dir" in out
    assert "TLS verification" in out
    assert "device credential not configured" in out


def test_policy_show_without_policy_fails(tmp_path, capsys):
    code = main(["--state-dir", str(tmp_path), "policy", "show"])
    assert code == 1
    assert "no usable policy" in capsys.readouterr().err


def test_events_enqueue_and_list_work_offline(tmp_path, capsys):
    assert (
        main(
            [
                "--state-dir",
                str(tmp_path),
                "events",
                "enqueue",
                "device.boot",
                "--severity",
                "info",
            ]
        )
        == 0
    )
    assert main(["--state-dir", str(tmp_path), "events", "list"]) == 0
    out = capsys.readouterr().out
    assert "device.boot" in out
    assert "pending: 1" in out


def test_events_flush_without_credential_fails(tmp_path, capsys):
    code = main(["--state-dir", str(tmp_path), "events", "flush"])
    assert code == 1
    assert "credential" in capsys.readouterr().err


def test_quarantine_list_empty(tmp_path, capsys):
    assert main(["--state-dir", str(tmp_path), "quarantine", "list"]) == 0
    out = capsys.readouterr().out
    assert "items: 0" in out


def test_quarantine_release_unknown_item_fails(tmp_path, capsys):
    code = main(["--state-dir", str(tmp_path), "quarantine", "release", "abc"])
    assert code == 1
    assert "error" in capsys.readouterr().err


def test_invalid_core_url_is_configuration_error(tmp_path, capsys):
    code = main(["--state-dir", str(tmp_path), "--core-url", "ftp://x", "doctor"])
    assert code == 1
    assert "configuration" in capsys.readouterr().out
