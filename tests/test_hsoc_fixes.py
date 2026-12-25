import json
import parsers


def test_hsoc01_unicode_line_separator_preserved():
    alert = {
        "id": "1234.56",
        "timestamp": "2026-12-25T10:00:00.000+0000",
        "rule": {"id": "5710", "level": 10, "description": "test", "groups": ["syslog"]},
        "agent": {"id": "001", "name": "host1"},
        "full_log": "Invalid user a\u2028b from 1.2.3.4",
    }
    raw = json.dumps(alert, ensure_ascii=False) + "\n"
    parsed = parsers.parse_wazuh_alerts_stream(raw)
    assert len(parsed) == 1
    assert "\u2028" in parsed[0]["full_log"]


def test_hsoc06_prune_scoped_to_checked_items(tmp_db):
    import database as db
    i1, _ = db.cve_item_upsert("cve-1", title="One", severity="critical")
    i2, _ = db.cve_item_upsert("cve-2", title="Two", severity="critical")
    a1 = db.asset_insert(name="srv1", exposure="internet", criticality="high")
    db.cve_match_upsert(i1, a1, "strong", "r", 10.0)
    db.cve_match_upsert(i2, a1, "strong", "r", 10.0)
    pruned = db.cve_matches_prune_untouched(set(), checked_item_ids={i2})
    assert pruned == 1
    with db.conn() as c:
        remaining = [r["cve_item_id"] for r in c.execute("SELECT cve_item_id FROM cve_matches").fetchall()]
    assert remaining == [i1]


def test_hsoc07_failed_cve_webhook_not_marked_notified(tmp_db, monkeypatch):
    import database as db
    import notifications
    import vulntrack
    monkeypatch.setattr(vulntrack, "db", db)
    monkeypatch.setattr(vulntrack, "get_config", lambda: {
        "alert_enabled": True, "alert_min_severity": "high", "alert_exposures": ["internet"],
    })
    monkeypatch.setattr(notifications, "deliver_vuln_match", lambda _m: [{"webhook": 1, "sent": False, "error": "503"}])
    i1, _ = db.cve_item_upsert("cve-fail", title="Fail", severity="critical")
    a1 = db.asset_insert(name="srv2", exposure="internet", criticality="high")
    mid, _ = db.cve_match_upsert(i1, a1, "strong", "r", 10.0)
    res = vulntrack.notify_new_matches()
    assert res["alerts_sent"] == 0
    with db.conn() as c:
        row = c.execute("SELECT notified_at FROM cve_matches WHERE id=?", (mid,)).fetchone()
    assert row["notified_at"] is None


def test_hsoc05_non_admin_blocked_on_fp_and_webhooks(tmp_db, monkeypatch):
    import database as db
    import auth
    import app as app_mod
    monkeypatch.setenv("SOC_POLLERS", "systemd")
    flask_app = app_mod.create_app()
    flask_app.config["TESTING"] = True
    uid = db.insert_user("viewer", auth.hash_password("Passw0rd!123"), role="user")
    client = flask_app.test_client()
    with client.session_transaction() as sess:
        sess["user_id"] = uid
        sess[auth._CSRF_SESSION_KEY] = "test-csrf"
    for method, url in [
        ("POST", "/api/fp/add"),
        ("DELETE", "/api/fp/1"),
        ("POST", "/api/webhooks"),
        ("PATCH", "/api/webhooks/1"),
        ("DELETE", "/api/webhooks/1"),
        ("POST", "/api/webhooks/1/test"),
    ]:
        r = client.open(url, method=method, json={}, headers={"X-CSRF-Token": "test-csrf"})
        assert r.status_code == 403, f"{method} {url} returned {r.status_code}, expected 403"
