from api.database import EvidenceRecord


def register(client, email):
    response = client.post("/api/auth/register", json={
        "email": email,
        "password": "Strong-Password-2026!",
        "display_name": "Evidence Reviewer",
        "workspace_name": "Evidence Workspace",
    })
    assert response.status_code == 201
    return {"Authorization": "Bearer " + response.json()["access_token"]}


def create_target(client, headers, name="QA Wallet"):
    response = client.post("/api/v2/targets", headers=headers, json={
        "name": name,
        "url": "https://qa.example.test",
        "environment": "qa",
        "authorisation_reference": "SEC-APPROVED-77",
        "scope_hosts": ["qa.example.test"],
        "excluded_paths": ["/logout"],
    })
    assert response.status_code == 201
    return response.json()["id"]


def test_evidence_is_redacted_persisted_and_included_in_assessment_report(authenticated_db_client):
    client = authenticated_db_client
    owner = register(client, "evidence-owner@example.test")
    target_id = create_target(client, owner)
    review = client.post("/api/v2/reviews/source", headers=owner, json={
        "target_id": target_id,
        "module": "wallet",
        "filename": "wallet_repo.py",
        "source": 'cursor.execute(f"SELECT balance FROM wallets WHERE id = {wallet_id}")',
    })
    assert review.status_code == 201
    finding_id = review.json()["findings"][0]["id"]
    findings = client.get("/api/v2/findings", headers=owner).json()
    assessment_id = findings["items"][0]["assessment_id"]

    evidence = client.post("/api/v2/evidence", headers=owner, json={
        "assessment_id": assessment_id,
        "finding_id": finding_id,
        "kind": "snippet",
        "title": "Redacted QA reproduction note",
        "source_label": "qa-wallet-review",
        "content": "password=top-secret-value; query used a bound test account",
    })
    assert evidence.status_code == 201
    assert "top-secret-value" not in evidence.json()["content"]
    assert "[REDACTED]" in evidence.json()["content"]

    listed = client.get("/api/v2/evidence?assessment_id=" + assessment_id, headers=owner)
    assert listed.status_code == 200
    assert listed.json()["total"] == 1

    report = client.get("/api/v2/assessments/" + assessment_id + "/report", headers=owner)
    assert report.status_code == 200
    assert report.json()["summary"]["findings_total"] == 1
    assert report.json()["summary"]["evidence_total"] == 1
    assert report.json()["findings"][0]["id"] == finding_id

    csv_report = client.get("/api/v2/assessments/" + assessment_id + "/report?format=csv", headers=owner)
    assert csv_report.status_code == 200
    assert "text/csv" in csv_report.headers["content-type"]
    assert "Redacted QA reproduction note" in csv_report.text


def test_evidence_requires_parent_and_workspace_scope(authenticated_db_client):
    client = authenticated_db_client
    owner_a = register(client, "evidence-a@example.test")
    owner_b = register(client, "evidence-b@example.test")
    target_id = create_target(client, owner_a, "QA Casino")
    assessment = client.post("/api/v2/assessments", headers=owner_a, json={
        "target_id": target_id, "mode": "passive", "module": "casino",
    }).json()
    no_parent = client.post("/api/v2/evidence", headers=owner_a, json={
        "kind": "note", "title": "No parent", "content": "This must be rejected",
    })
    assert no_parent.status_code == 422

    foreign = client.post("/api/v2/evidence", headers=owner_b, json={
        "assessment_id": assessment["id"], "kind": "note",
        "title": "Foreign workspace", "content": "Should not be stored",
    })
    assert foreign.status_code == 404

    assert client.get("/api/v2/evidence", headers=owner_b).json()["total"] == 0
    assert client.get("/api/v2/assessments/" + assessment["id"] + "/report", headers=owner_b).status_code == 404


def test_evidence_endpoints_require_authentication(authenticated_db_client):
    client = authenticated_db_client
    assert client.get("/api/v2/evidence").status_code == 401
    assert client.post("/api/v2/evidence", json={
        "assessment_id": "00000000-0000-0000-0000-000000000000",
        "kind": "note", "title": "Evidence", "content": "Private",
    }).status_code == 401


def test_assessment_pdf_report_download(authenticated_db_client):
    client = authenticated_db_client
    owner = register(client, "pdf-report@example.test")
    target_id = create_target(client, owner, "QA Payments")
    review = client.post("/api/v2/reviews/source", headers=owner, json={
        "target_id": target_id,
        "module": "payments",
        "filename": "payment_repo.py",
        "source": 'cursor.execute(f"SELECT * FROM payments WHERE id = {payment_id}")',
    })
    assert review.status_code == 201
    findings = client.get("/api/v2/findings", headers=owner).json()
    assessment_id = findings["items"][0]["assessment_id"]
    response = client.get(
        "/api/v2/assessments/" + assessment_id + "/report?format=pdf",
        headers=owner,
    )
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("application/pdf")
    assert response.content.startswith(b"%PDF-")
    assert "attachment;" in response.headers["content-disposition"]
    assert len(response.content) > 500
