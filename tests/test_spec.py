from pathlib import Path

from authzcheck.spec import load_spec

VAMPI = Path(__file__).resolve().parent.parent / "lab" / "vampi" / "openapi3.yml"


def test_load_vampi_spec():
    _, ops = load_spec(VAMPI)
    keys = {o.key for o in ops}
    assert "GET /books/v1/{book_title}" in keys
    book = next(o for o in ops if o.key == "GET /books/v1/{book_title}")
    assert book.path_params == ["book_title"]
    me = next(o for o in ops if o.key == "GET /me")
    assert me.security is True
