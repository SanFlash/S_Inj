def headers(token):
    return {"Authorization": "Bearer " + token}


def register(client, email, display, workspace):
    payload = {
        "email": email,
        "password": "Strong-Password-2026!",
        "display_name": display,
        "workspace_name": workspace,
    }
    response = client.post("/api/auth/register", json=payload)
    assert response.status_code == 201
    return response.json()


def test_owner_can_add_change_and_remove_workspace_member(authenticated_db_client):
    owner = register(authenticated_db_client, "owner2@example.test", "Owner Two", "Workspace Two")
    member = register(authenticated_db_client, "analyst@example.test", "Analyst One", "Analyst Home")
    h = headers(owner["access_token"])

    added = authenticated_db_client.post("/api/v2/members", headers=h, json={
        "email": "analyst@example.test", "role": "analyst"
    })
    assert added.status_code == 201
    assert added.json()["role"] == "analyst"

    listed = authenticated_db_client.get("/api/v2/members", headers=h)
    assert listed.status_code == 200
    assert {x["email"] for x in listed.json()} == {"owner2@example.test", "analyst@example.test"}

    changed = authenticated_db_client.patch(
        "/api/v2/members/" + member["user"]["id"], headers=h, json={"role": "viewer"}
    )
    assert changed.status_code == 200
    assert changed.json()["role"] == "viewer"

    removed = authenticated_db_client.delete("/api/v2/members/" + member["user"]["id"], headers=h)
    assert removed.status_code == 200
    assert removed.json()["status"] == "removed"


def test_workspace_switch_issues_token_for_existing_membership(authenticated_db_client):
    owner = register(authenticated_db_client, "switcher@example.test", "Switcher", "Primary")
    second = register(authenticated_db_client, "second@example.test", "Second Owner", "Secondary")
    h = headers(second["access_token"])
    added = authenticated_db_client.post("/api/v2/members", headers=h, json={
        "email": "switcher@example.test", "role": "analyst"
    })
    assert added.status_code == 201

    switched = authenticated_db_client.post(
        "/api/workspaces/" + second["workspace"]["id"] + "/switch",
        headers=headers(owner["access_token"]),
    )
    assert switched.status_code == 200
    token = switched.json()["access_token"]
    me = authenticated_db_client.get("/api/auth/me", headers=headers(token))
    assert me.status_code == 200
    assert me.json()["workspace_id"] == second["workspace"]["id"]
    assert me.json()["role"] == "analyst"


def test_last_workspace_owner_cannot_be_demoted_or_removed(authenticated_db_client):
    owner = register(authenticated_db_client, "sole-owner@example.test", "Sole Owner", "Only Workspace")
    h = headers(owner["access_token"])
    user_id = owner["user"]["id"]
    demote = authenticated_db_client.patch("/api/v2/members/" + user_id, headers=h, json={"role": "viewer"})
    assert demote.status_code == 409
    remove = authenticated_db_client.delete("/api/v2/members/" + user_id, headers=h)
    assert remove.status_code == 409


def test_non_owner_cannot_manage_workspace_members(authenticated_db_client):
    owner = register(authenticated_db_client, "manager-owner@example.test", "Owner", "Management")
    analyst = register(authenticated_db_client, "manager-analyst@example.test", "Analyst", "Analyst Space")
    h = headers(owner["access_token"])
    assert authenticated_db_client.post("/api/v2/members", headers=h, json={
        "email": "manager-analyst@example.test", "role": "analyst"
    }).status_code == 201
    analyst_workspace = authenticated_db_client.post(
        "/api/workspaces/" + owner["workspace"]["id"] + "/switch",
        headers=headers(analyst["access_token"]),
    )
    assert analyst_workspace.status_code == 200
    denied = authenticated_db_client.post("/api/v2/members", headers=headers(analyst_workspace.json()["access_token"]), json={
        "email": "manager-owner@example.test", "role": "viewer"
    })
    assert denied.status_code == 403
