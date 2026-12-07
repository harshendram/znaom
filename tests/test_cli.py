import io
import sys

from kavach.cli import safe_console


def test_human_view_survives_a_console_that_cannot_encode_it(monkeypatch):
    """Windows redirects output in cp1252, which has no arrow: printing the human view must not crash."""
    buf = io.BytesIO()
    monkeypatch.setattr(sys, "stdout", io.TextIOWrapper(buf, encoding="cp1252"))
    safe_console()
    print("list_buckets → 2.tags.description …")
    sys.stdout.flush()
    assert buf.getvalue().decode("cp1252").startswith("list_buckets ? 2.tags.description …")  # cp1252 has …
