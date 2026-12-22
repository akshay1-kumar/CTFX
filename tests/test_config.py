import pytest
import yaml

from ctfx.config import CONFIG_FILES, init_user_config, load_config
from ctfx.config.loader import default_text
from ctfx.config.models import AIMode, Permission
from ctfx.core.errors import ConfigError

GUARDED = [
    "external_network",
    "active_scan",
    "exploitation",
    "intrusive",
    "destructive",
    "privileged",
]


def load(paths, **env):
    return load_config(paths, env)


def test_defaults_are_valid_and_safe(paths):
    config = load(paths)
    assert config.ai.mode is AIMode.OFF
    assert config.ai.privacy.allow_cloud is False
    assert config.integrations.gateway.host == "127.0.0.1"
    assert len(config.categories.categories) == 11
    assert "HICAS" in config.settings.flags.prefixes
    for action in GUARDED:
        assert getattr(config.permissions.actions, action) is Permission.APPROVAL


def test_user_file_overrides_only_what_it_names(paths, write_config):
    write_config("settings", "limits:\n  max_file_mb: 7\n")
    limits = load(paths).settings.limits
    assert (limits.max_file_mb, limits.max_archive_depth) == (7, 5)


def test_environment_beats_user_file(paths, write_config):
    write_config("settings", "limits:\n  max_file_mb: 7\n")
    config = load(paths, CTFX__SETTINGS__LIMITS__MAX_FILE_MB="9")
    assert config.settings.limits.max_file_mb == 9


@pytest.mark.parametrize("action", GUARDED)
def test_guarded_actions_cannot_be_automatic(paths, write_config, action):
    write_config("permissions", f"actions:\n  {action}: auto\n")
    with pytest.raises(ConfigError, match=action):
        load(paths)


@pytest.mark.parametrize("action", GUARDED)
def test_environment_cannot_make_guarded_actions_automatic(paths, action):
    with pytest.raises(ConfigError, match=action):
        load(paths, **{f"CTFX__PERMISSIONS__ACTIONS__{action.upper()}": "auto"})


def test_actions_can_be_denied(paths, write_config):
    write_config("permissions", "actions:\n  local_analysis: deny\n  privileged: deny\n")
    actions = load(paths).permissions.actions
    assert actions.local_analysis is actions.privileged is Permission.DENY


@pytest.mark.parametrize(
    ("name", "text", "message"),
    [
        ("settings", "log_levle: INFO", "log_levle"),
        ("settings", "limits:\n  max_file_mb: 0", "greater than 0"),
        ("settings", "limits: null", "limits"),
        ("settings", "- a\n- b", "top level"),
        ("settings", "limits: [", "YAML error at line"),
        ("permissions", "actions:\n  privileged: deny\n  privileged: approval", "duplicate key"),
        ("settings", "database: !!python/object/apply:os.system ['true']", "YAML error"),
        ("integrations", "gateway:\n  host: 0.0.0.0", "loopback"),
        ("integrations", "gateway:\n  host: example.com", "loopback"),
        ("integrations", "applications:\n  zap:\n    endpoint: file:///etc/passwd", "http"),
        ("ai", "provider: nope", "not listed"),
        ("ai", "mode: assist", "no model"),
        (
            "ai",
            "mode: assist\nprovider: openai\nproviders:\n  openai:\n    model: m",
            "allow_cloud",
        ),
        ("ai", "providers:\n  ollama:\n    endpoint: http://10.0.0.5:11434", "loopback"),
    ],
)
def test_bad_configuration_is_rejected(paths, write_config, name, text, message):
    write_config(name, text)
    with pytest.raises(ConfigError, match=message):
        load(paths)


@pytest.mark.parametrize("variable", ["CTFX__NOPE__A", "CTFX__SETTINGS", "CTFX__SETTINGS____A"])
def test_malformed_environment_override(paths, variable):
    with pytest.raises(ConfigError, match=variable):
        load(paths, **{variable: "1"})


@pytest.mark.parametrize(
    ("name", "text"),
    [
        ("ai", "providers:\n  openai:\n    api_key_env: sk-SECRETVALUE1234567890"),
        ("ai", "providers:\n  openai:\n    api_key: sk-SECRETVALUE1234567890"),
        ("integrations", "applications:\n  zap:\n    endpoint: http://u:SECRETVALUE@127.0.0.1"),
        ("ai", "api_key: 'sk-SECRETVALUE1234567890"),
    ],
)
def test_pasted_secret_is_rejected_and_not_echoed(paths, write_config, name, text):
    write_config(name, text)
    with pytest.raises(ConfigError) as caught:
        load(paths)
    assert "SECRETVALUE" not in str(caught.value)
    assert caught.value.__cause__ is None and caught.value.__suppress_context__


def test_remote_gateway_needs_explicit_switch(paths, write_config):
    write_config("integrations", "gateway:\n  host: 0.0.0.0\n  allow_remote: true")
    assert load(paths).integrations.gateway.host == "0.0.0.0"


def test_unreadable_user_file(paths, write_config):
    write_config("settings", "")
    (paths.config_dir / "settings.yaml").write_bytes(b"\xff\xfe\xff")
    with pytest.raises(ConfigError, match="Cannot read"):
        load(paths)


def test_init_writes_inert_templates_and_keeps_existing(paths, write_config):
    write_config("ai", "# mine\n")
    created, kept = init_user_config(paths)
    assert (len(created), len(kept)) == (5, 1)
    assert (paths.config_dir / "ai.yaml").read_text() == "# mine\n"
    config = load(paths)
    assert len(config.user_files) == 6
    assert (
        config.settings
        == load_config(paths.__class__.from_env({"CTFX_HOME": "/none"}), {}).settings
    )


def test_templates_are_the_defaults_when_uncommented(paths):
    init_user_config(paths)
    for name in CONFIG_FILES:
        lines = (paths.config_dir / f"{name}.yaml").read_text().splitlines()[2:]
        restored = "\n".join(line[2:] for line in lines)
        assert yaml.safe_load(restored) == yaml.safe_load(default_text(name))
