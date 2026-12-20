from api.index import review_source


def test_django_raw_interpolation_is_detected():
    source = 'User.objects.raw(f"SELECT * FROM users WHERE id = {user_id}")'
    findings = review_source(source, "views.py", "player_management")
    assert "SG-SQL-008" in {item["rule_id"] for item in findings}


def test_sqlalchemy_text_interpolation_is_detected():
    source = 'stmt = text(f"SELECT * FROM users WHERE id = {user_id}")'
    findings = review_source(source, "repository.py", "player_management")
    assert "SG-SQL-009" in {item["rule_id"] for item in findings}


def test_node_query_concatenation_is_detected():
    source = 'db.query("SELECT * FROM users WHERE id = " + userId)'
    findings = review_source(source, "users.js", "player_management")
    assert "SG-SQL-010" in {item["rule_id"] for item in findings}
