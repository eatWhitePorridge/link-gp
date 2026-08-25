from __future__ import annotations

import json

import payment_batch


def fake_token(label: str) -> str:
    return f"{label}{'a' * 120}.payload.signature"


def test_json_accounts_preserve_their_own_session_tokens() -> None:
    first = fake_token("one")
    second = fake_token("two")
    payload = {
        "accounts": [
            {"accessToken": first, "sessionToken": "session-one"},
            {
                "access_token": second,
                "cookies": "foo=bar; __Secure-next-auth.session-token=session-two",
            },
        ]
    }

    assert payment_batch.parse_account_credentials(json.dumps(payload)) == [
        (first, "session-one"),
        (second, "session-two"),
    ]


def test_gopay_child_receives_only_the_supplied_session_token(tmp_path) -> None:
    env = payment_batch.child_environment(
        "gopay",
        fake_token("one"),
        tmp_path / "proxies.txt",
        tmp_path / "state.json",
        session_token="session-one",
    )

    assert env["GOPAY_SESSION_TOKEN"] == "session-one"
    assert env["PP_SESSION_TOKEN"] == "session-one"
