from api.index import review_source


def test_php_dynamic_query_is_detected():
    source = '$db->query("SELECT * FROM users WHERE id = " . $userId);'
    findings = review_source(source, "UserRepository.php", "player_management")
    assert "SG-SQL-006" in {item["rule_id"] for item in findings}


def test_java_statement_concatenation_is_detected():
    source = 'statement.executeQuery("SELECT * FROM users WHERE id = " + userId);'
    findings = review_source(source, "UserRepository.java", "player_management")
    assert "SG-SQL-007" in {item["rule_id"] for item in findings}


def test_safe_parameterised_java_query_is_not_flagged_by_java_rule():
    source = 'statement.executeQuery("SELECT * FROM users WHERE id = ?");'
    findings = review_source(source, "UserRepository.java", "player_management")
    assert "SG-SQL-007" not in {item["rule_id"] for item in findings}
