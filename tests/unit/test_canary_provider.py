"""Validation rules for Canarytokens materials beyond the original three."""

from __future__ import annotations

import pytest

from honeypot.canary.provider import TokenMaterialError, validate_material

WG_CONFIG = "[Interface]\nPrivateKey = abc123=\nAddress = 10.0.0.2/32\n"
KUBECONFIG = "apiVersion: v1\nkind: Config\nclusters:\n- cluster: {}\n"
AWS_BLOCK = (
    "[default]\n"
    "aws_access_key_id = AKIAIOSFODNN7EXAMPLE\n"
    "aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\n"
)


@pytest.mark.parametrize(
    ("token_type", "material", "expected"),
    [
        ("aws_keys", AWS_BLOCK, AWS_BLOCK.strip()),
        ("aws_keys", "AKIAIOSFODNN7EXAMPLE", "AKIAIOSFODNN7EXAMPLE"),
        ("credit_card", "4111 1111 1111 1111", "4111 1111 1111 1111"),
        ("wireguard", WG_CONFIG, WG_CONFIG.strip()),
        ("kubeconfig", KUBECONFIG, KUBECONFIG.strip()),
        (
            "mcp_config",
            '{"mcpServers": {"x": {"command": "npx"}}}',
            '{"mcpServers": {"x": {"command": "npx"}}}',
        ),
        (
            "sql_server",
            "Server=canary.example.invalid;Database=db;User Id=u;Password=p",
            "Server=canary.example.invalid;Database=db;User Id=u;Password=p",
        ),
        (
            "sensitive_command",
            "nslookup abc.canarytokens.test",
            "nslookup abc.canarytokens.test",
        ),
        ("unique_email", "Unique@Example.COM", "unique@example.com"),
        (
            "svg",
            "https://canary.example.invalid/pixel.gif",
            "https://canary.example.invalid/pixel.gif",
        ),
        (
            "svg",
            "<svg><image href='https://canary.example.invalid/x.svg'/></svg>",
            "https://canary.example.invalid/x.svg",
        ),
    ],
)
def test_valid_materials(token_type, material, expected):
    assert validate_material(token_type, material) == expected


@pytest.mark.parametrize(
    ("token_type", "material"),
    [
        ("aws_keys", "hello world"),
        ("credit_card", "4111 1111 1111 1112"),
        ("credit_card", "not-a-card"),
        ("wireguard", "[Interface]\nAddress = 10.0.0.2/32\n"),
        ("kubeconfig", "clusters: []\n"),
        ("mcp_config", "not json at all"),
        ("sql_server", "Server db without equals"),
        ("sensitive_command", "line one\nline two"),
        ("unique_email", "not-an-email"),
        ("svg", "notaurl"),
        ("svg", "<svg><image href='ftp://example.invalid/x'/></svg>"),
    ],
)
def test_invalid_materials(token_type, material):
    with pytest.raises(TokenMaterialError):
        validate_material(token_type, material)
