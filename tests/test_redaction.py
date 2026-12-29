from eeds_gateway.redaction import REDACTED, Redactor


def test_redacts_known_secret_values():
    redactor = Redactor(["super-secret-token-value"])
    text = "Authorization failed for super-secret-token-value on host"
    assert "super-secret-token-value" not in redactor.redact_text(text)
    assert REDACTED in redactor.redact_text(text)


def test_redacts_sensitive_keys_and_bearer_headers():
    redactor = Redactor()
    payload = {
        "password": "hunter2-not-real",
        "nested": {"api_key": "abcd1234", "ok": True},
        "header": "Bearer abcdefghijklmnop",
        "proxmox": "PVEAPIToken=user@pve!gw=aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
    }
    redacted = redactor.redact(payload)
    assert redacted["password"] == REDACTED
    assert redacted["nested"]["api_key"] == REDACTED
    assert redacted["nested"]["ok"] is True
    assert "abcdefghijklmnop" not in redacted["header"]
    assert "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee" not in redacted["proxmox"]


def test_short_values_are_not_treated_as_secrets():
    redactor = Redactor(["abc"])
    assert redactor.redact_text("abc") == "abc"
