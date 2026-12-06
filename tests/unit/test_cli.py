from honeypot.cli import COMMANDS, main


def test_version_command_is_registered():
    assert "version" in COMMANDS
    assert main(["version"]) == 0
