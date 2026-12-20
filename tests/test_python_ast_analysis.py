from api.static_analysis import analyse_python_source


def test_ast_detects_tainted_value_in_dynamic_sql_variable():
    source = """user_id = request.args.get("id")
query = "SELECT * FROM users WHERE id = " + user_id
cursor.execute(query)
"""
    findings = analyse_python_source(source, "users.py", "player_management")
    assert any(item["rule_id"] == "SG-SQL-011" for item in findings)


def test_ast_does_not_flag_bound_parameter_value():
    source = """user_id = request.args.get("id")
cursor.execute("SELECT * FROM users WHERE id = ?", (user_id,))
"""
    findings = analyse_python_source(source, "users.py", "player_management")
    assert not findings


def test_ast_detects_dynamic_sql_inside_function_scope():
    source = """def load_user(request, cursor):
    user_id = request.args.get("id")
    statement = f"SELECT * FROM users WHERE id = {user_id}"
    cursor.execute(statement)
"""
    findings = analyse_python_source(source, "users.py", "player_management")
    assert any(item["rule_id"] == "SG-SQL-011" for item in findings)


def test_ast_ignores_invalid_python_without_execution():
    findings = analyse_python_source("def broken(:\n pass", "broken.py", "general")
    assert findings == []


def test_ast_detects_tainted_argument_passed_to_helper_sink():
    source = """def run_query(value, cursor):
    sql = f"SELECT * FROM users WHERE name = '{value}'"
    cursor.execute(sql)

def endpoint(request, cursor):
    value = request.args.get("name")
    run_query(value, cursor)
"""
    findings = analyse_python_source(source, "users.py", "player_management")
    assert any(item["line"] == 3 and item["rule_id"] == "SG-SQL-011" for item in findings)


def test_ast_detects_query_returned_from_helper_then_executed():
    source = """def build_query(value):
    return "SELECT * FROM users WHERE name = '" + value + "'"

def endpoint(request, cursor):
    value = request.args.get("name")
    query = build_query(value)
    cursor.execute(query)
"""
    findings = analyse_python_source(source, "users.py", "player_management")
    assert any(item["line"] == 7 and item["rule_id"] == "SG-SQL-011" for item in findings)
