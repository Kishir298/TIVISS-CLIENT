from __future__ import annotations

import json

import pytest

from tiviss_client.config import ClientConfig, ConfigError, load_config


def test_defaults_are_tls_verified():
    config = ClientConfig()
    assert config.tls_verify is True
    assert config.core_url.startswith("https://")


def test_credential_is_excluded_from_repr():
    config = ClientConfig(credential="super-secret-credential")
    assert "super-secret-credential" not in repr(config)
    assert config.has_credential is True


def test_plain_http_requires_explicit_opt_out():
    with pytest.raises(ConfigError):
        ClientConfig(core_url="http://localhost:8080")
    config = ClientConfig(core_url="http://localhost:8080", tls_verify=False)
    assert config.tls_verify is False


def test_load_config_precedence(tmp_path):
    config_file = tmp_path / "client.json"
    config_file.write_text(
        json.dumps({"core_url": "https://file.example", "device_id": "file-device"}),
        encoding="utf-8",
    )
    config = load_config(
        config_file=config_file,
        env={"TIVISS_DEVICE_ID": "env-device", "TIVISS_STATE_DIR": str(tmp_path / "s")},
        device_id="override-device",
    )
    assert config.core_url == "https://file.example"
    assert config.device_id == "override-device"


def test_credential_file_is_read(tmp_path):
    credential = tmp_path / "cred"
    credential.write_text("device.secret\n", encoding="utf-8")
    config = load_config(
        config_file=tmp_path / "missing.json",
        env={"TIVISS_CREDENTIAL_FILE": str(credential)},
    )
    assert config.credential == "device.secret"


def test_unknown_config_file_is_ignored(tmp_path):
    config = load_config(config_file=tmp_path / "nope.json", env={})
    assert config.device_id == ""


def test_state_paths_are_derived(tmp_path):
    config = ClientConfig(state_dir=tmp_path)
    assert config.cache_path == tmp_path / "policy.json"
    assert config.event_db_path.name == "security_events.sqlite3"
    config.ensure_state_dir()
    assert tmp_path.is_dir()
