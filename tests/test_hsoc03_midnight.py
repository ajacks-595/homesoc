import json
import database as db
import sync
import wazuh


def test_hsoc03_reads_previous_day_when_last_seen_missing(tmp_path, monkeypatch):
    monkeypatch.setattr(db, "DB_PATH", tmp_path / "test.db")
    db.init_db()
    # Seed last seen alert from yesterday before midnight
    db.insert_alerts_bulk([{
        "wazuh_id": "prev-1",
        "timestamp": "2026-12-29T23:55:00+0000",
        "agent_name": "host1",
        "rule_id": "100",
        "rule_level": 5,
        "rule_description": "old",
    }])
    called = []
    monkeypatch.setattr(
        wazuh,
        "fetch_alerts_tail",
        lambda max_bytes=8 * 1024 * 1024: json.dumps({
            "id": "today-1",
            "timestamp": "2026-12-30T00:02:00+0000",
            "agent": {"name": "host1"},
            "rule": {"id": "101", "level": 5, "description": "today"},
        }) + "\n",
    )

    def fake_prev(max_bytes=8 * 1024 * 1024, now=None):
        called.append(True)
        return json.dumps({
            "id": "mid-1",
            "timestamp": "2026-12-29T23:58:00+0000",
            "agent": {"name": "host1"},
            "rule": {"id": "102", "level": 6, "description": "midnight"},
        }) + "\n"

    monkeypatch.setattr(wazuh, "fetch_previous_day_alerts_tail", fake_prev)
    res = sync.sync_recent_alerts(dispatch_notifications=False)
    assert called, "expected previous-day archive fetch after midnight rotation"
    assert res["inserted"] == 2
