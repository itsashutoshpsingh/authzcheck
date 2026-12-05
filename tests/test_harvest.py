from authzcheck.harvest import body_similarity, contains_markers, harvest_values, id_candidates


def test_similarity_identical():
    assert body_similarity({"a": 1, "b": 2}, {"a": 1, "b": 2}) == 1.0


def test_similarity_disjoint():
    assert body_similarity({"a": 1}, {"z": 9}) == 0.0


def test_similarity_order_independent_for_lists():
    a = {"items": [{"id": 1}, {"id": 2}]}
    b = {"items": [{"id": 2}, {"id": 1}]}
    assert body_similarity(a, b) == 1.0


def test_harvest_and_id_candidates():
    raw = {}
    harvest_values({"orders": [{"id": "A1", "name": "x"}, {"id": "A2"}], "uuid": "u-9"}, raw)
    ids = id_candidates(raw)
    assert "id" in ids and set(ids["id"]) == {"A1", "A2"}
    assert "uuid" in ids
    assert "name" not in ids  # not an id-looking field


def test_contains_markers():
    assert contains_markers('{"email":"a@b.com"}', ["a@b.com", "zzz"]) == ["a@b.com"]
