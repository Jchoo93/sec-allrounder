import json
import os

from collector import store
from collector.adapters import Wazuh4Adapter
from collector.tailer import Tailer
from conftest import load_fixture


def _settings(settings, path):
    return settings.__class__(**{**settings.__dict__, "wazuh_alerts_path": str(path)})


def _write(path, alerts, mode="a"):
    with open(path, mode) as f:
        for a in alerts:
            f.write(json.dumps(a) + "\n")


def test_tail_resume_from_offset(db, settings, tmp_path):
    path = tmp_path / "alerts.json"
    sshd = load_fixture("wazuh_sshd_alert.json")
    _write(path, [{**sshd, "id": "1"}, {**sshd, "id": "2"}])
    t = Tailer(_settings(settings, path))
    assert t.run_once(db) == 2
    assert t.run_once(db) == 0                       # 오프셋 저장 → 다시 읽지 않음
    _write(path, [{**sshd, "id": "3"}])
    assert Tailer(_settings(settings, path)).run_once(db) == 1   # 새 인스턴스(재시작)도 이어 읽기
    assert db.execute("select max(occurrence_count) oc from events").fetchone()["oc"] == 3


def test_tail_partial_line_and_bad_json(db, settings, tmp_path):
    path = tmp_path / "alerts.json"
    sshd = load_fixture("wazuh_sshd_alert.json")
    with open(path, "w") as f:
        f.write("this is not json\n")
        f.write(json.dumps({**sshd, "id": "a"}) + "\n")
        f.write(json.dumps({**sshd, "id": "b"})[:40])   # 쓰는 중인 줄
    t = Tailer(_settings(settings, path))
    assert t.run_once(db) == 1
    assert db.execute("select count(*) n from dead_letter where stage='wazuh-tail'").fetchone()["n"] == 1
    with open(path, "a") as f:
        f.write(json.dumps({**sshd, "id": "b"})[40:] + "\n")
    assert t.run_once(db) == 1


def test_tail_rotation_resets(db, tmp_path):
    path = tmp_path / "alerts.json"
    _write(path, [{"a": 1}, {"a": 2}], mode="w")
    ad = Wazuh4Adapter(str(path), lambda p: store.get_offset(db, p), lambda p, i, o: store.set_offset(db, p, i, o))
    assert len(list(ad.iter_alerts())) == 2
    ad.commit()
    os.rename(path, tmp_path / "alerts.json.1")       # 로테이션
    _write(path, [{"a": 3}], mode="w")
    assert [x["a"] for x in ad.iter_alerts()] == [3]


def test_relayed_falco_dedup_with_webhook(db, settings, tmp_path):
    """같은 Falco 이벤트가 webhook 과 Wazuh(syslog) 두 경로로 와도 1건."""
    from collector.models import FalcoPayload
    from collector.pipeline import ingest_falco

    assert ingest_falco(db, settings, FalcoPayload(**load_fixture("falco_webhook.json")), via="webhook") == "created"
    path = tmp_path / "alerts.json"
    _write(path, [load_fixture("wazuh_relayed_falco.json")], mode="w")
    Tailer(_settings(settings, path)).run_once(db)
    assert db.execute("select count(*) n from events").fetchone()["n"] == 1


def test_below_min_level_skipped(db, settings, tmp_path):
    path = tmp_path / "alerts.json"
    low = load_fixture("wazuh_sshd_alert.json")
    low["rule"] = {**low["rule"], "level": 5, "id": "5716"}
    _write(path, [low], mode="w")
    Tailer(_settings(settings, path)).run_once(db)
    assert db.execute("select count(*) n from events").fetchone()["n"] == 0
