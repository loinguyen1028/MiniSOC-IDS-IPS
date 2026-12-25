"""Unit test cho wazuh/custom-telegram.py.

Telegram API được giả lập nên không gửi tin thật và không cần token.
Chạy từ thư mục gốc của kho: python3 -m pytest tests -v
"""

import importlib.util
import json
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest

WAZUH_DIR = Path(__file__).resolve().parent.parent / "wazuh"
SCRIPT = WAZUH_DIR / "custom-telegram.py"
RULES = WAZUH_DIR / "local_rules.xml"


@pytest.fixture
def tg(tmp_path, monkeypatch):
    """Nạp script, thay Telegram API và đồng hồ bằng bản giả lập."""
    spec = importlib.util.spec_from_file_location("custom_telegram", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    module.BOT_TOKEN = "TEST"
    module.CHAT_ID = "1"
    module.CACHE_FILE = str(tmp_path / "cache.txt")
    module.sent = []       # các tin đã "gửi"
    module.api_ok = True   # kết quả API giả lập trả về
    module.now = 1000.0    # thời gian hiện tại, tính bằng giây

    class FakeResponse:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def read(self):
            return json.dumps({"ok": module.api_ok}).encode()

    def fake_urlopen(request, **kwargs):
        module.sent.append(request.data)
        return FakeResponse()

    def run(alert):
        """Ghi cảnh báo ra tệp rồi gọi main() giống Wazuh Integratord."""
        path = tmp_path / "alert.json"
        path.write_text(json.dumps(alert), encoding="utf-8")
        monkeypatch.setattr(sys, "argv", ["custom-telegram.py", str(path)])
        return module.main()

    monkeypatch.setattr(module.urllib.request, "urlopen", fake_urlopen)
    monkeypatch.setattr(module.time, "time", lambda: module.now)
    module.run = run
    return module


def make_alert(rule_id="100013", level=12, description="PHP2Shell", **rule):
    """Tạo một cảnh báo IPS mẫu đã bị DROP."""
    return {
        "rule": {
            "id": rule_id, "level": level, "description": description, **rule
        },
        "agent": {"id": "1", "name": "IPS"},
        "timestamp": "2026-12-24T18:00:00.000+0700",
        "data": {
            "src_ip": "1.1.1.1",
            "dest_ip": "2.2.2.2",
            "dest_port": 80,
            "alert": {"action": "blocked", "signature_id": 1000006},
        },
    }


# ---------- Lọc và chống gửi trùng ----------
def test_dedup_300_seconds(tg):
    """Giây 299 bị giữ lại, giây 300 được gửi lại."""
    tg.run(make_alert())
    tg.now = 1299
    tg.run(make_alert())
    assert len(tg.sent) == 1

    tg.now = 1300
    tg.run(make_alert())
    assert len(tg.sent) == 2


@pytest.mark.parametrize("level, label", [
    (6, "LOW"), (7, "MEDIUM"), (11, "MEDIUM"),
    (12, "HIGH"), (13, "HIGH"), (14, "CRITICAL"),
])
def test_severity(tg, level, label):
    assert tg.severity(level)[1] == label


def test_below_level_7_not_sent(tg):
    assert tg.run(make_alert(level=6)) == 0
    assert not tg.sent


def test_noise_filtered_but_health_kept(tg):
    tg.run(make_alert(description="SURICATA TCP x"))
    assert not tg.sent

    tg.run(make_alert(
        "100016", 7, "Wazuh agent started", groups=["soc_health"]
    ))
    assert len(tg.sent) == 1


# ---------- Xử lý lỗi ----------
def test_api_failure_is_retried(tg):
    """API lỗi thì không ghi cache, lần sau vẫn gửi được."""
    tg.api_ok = False
    assert tg.run(make_alert()) == 1

    tg.api_ok = True
    assert tg.run(make_alert()) == 0
    assert len(tg.sent) == 2


def test_missing_token(tg):
    tg.BOT_TOKEN = ""
    assert tg.run(make_alert()) == 1


def test_missing_argument(tg, monkeypatch):
    monkeypatch.setattr(sys, "argv", ["custom-telegram.py"])
    assert tg.main() == 2


# ---------- Khớp với bộ luật ----------
def test_categories_match_local_rules(tg):
    """Cách phân loại theo Rule ID phải khớp với SID trong local_rules.xml."""
    checked = 0
    for rule in ET.parse(RULES).getroot().iter("rule"):
        sid = rule.find("field").text.strip("^$")
        category = tg.SID_CATEGORIES.get(sid)
        if category:
            checked += 1
            assert tg.RULE_CATEGORIES[rule.get("id")] == category
    assert checked == 11


def test_health_rule_ids(tg):
    assert set(tg.HEALTH_STATES) == {str(i) for i in range(100015, 100025)}

    text, _, _ = tg.build_message(
        make_alert("100024", 8, "x", groups=["soc_health"])
    )
    assert "AGENT DISCONNECTED" in text


# ---------- Nội dung tin nhắn ----------
def test_health_log_file(tg):
    alert = make_alert("100022", 8, "x", groups=["soc_health"])
    alert["data"] = {"log_file": "/var/log/a"}
    text, key, _ = tg.build_message(alert)
    assert "/var/log/a" in text
    assert "/var/log/a" in key


def test_drop_and_mitre(tg):
    text, _, _ = tg.build_message(
        make_alert(mitre={"id": ["T1190"], "technique": ["Exploit"]})
    )
    assert "DROP" in text
    assert "T1190 (Exploit)" in text
    assert "2.2.2.2:80" in text


def test_defender_message(tg):
    alert = {
        "rule": {
            "id": "62123", "level": 12, "description": "Windows Defender"
        },
        "agent": {"id": "5", "name": "PC-CNTT", "ip": "192.168.21.10"},
        "data": {"win": {"eventdata": {
            "Threat Name": "EICAR", "path": "C:\\x"
        }}},
    }
    text, _, _ = tg.build_message(alert)
    assert "EICAR" in text
    assert "PC-CNTT" in text

    alert["rule"]["id"] = "62124"
    assert "xử lý" in tg.build_message(alert)[0]


def test_allowed_action_and_html_escape(tg):
    alert = make_alert("9", 12, "xss <b>")
    alert["data"]["alert"] = {"action": "allowed", "signature_id": 1}
    text, _, _ = tg.build_message(alert)
    assert "&lt;b&gt;" in text
    assert "Chưa chặn" in text


@pytest.mark.parametrize("agent, source", [
    ("ids", "Suricata IDS"), ("web", "Wazuh Agent"),
])
def test_detection_source(tg, agent, source):
    assert tg.detection_source({"agent": {"name": agent}}) == source


def test_format_time(tg):
    expected = "24/12/2026 16:00:00 (UTC+7)"
    assert tg.format_time("2026-12-24T09:00:00Z") == expected
    assert tg.format_time("bad") == "bad"
