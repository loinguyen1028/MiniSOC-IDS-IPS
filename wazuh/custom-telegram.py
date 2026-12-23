#!/usr/bin/env python3
# SOC Miniature Lab - Wazuh Telegram Integration

import sys
import json
import urllib.request
import urllib.parse
import ssl
import time
import fcntl
import re

from datetime import datetime, timezone, timedelta
from html import escape


# ==========================================
# 1. CAU HINH TELEGRAM
# ==========================================

# Token va Chat ID nam trong file rieng, KHONG dua len Git.
SECRET_FILE = "/var/ossec/etc/telegram.secret"


def load_secret():
    try:
        with open(SECRET_FILE, encoding="utf-8") as f:
            token, chat_id = f.read().split()
        return token, chat_id
    except (OSError, ValueError):
        return "", ""


BOT_TOKEN, CHAT_ID = load_secret()

CACHE_FILE = "/var/ossec/logs/telegram_cache.txt"
CACHE_TTL = 300
MIN_TELEGRAM_LEVEL = 7
VN_TZ = timezone(timedelta(hours=7))


# ==========================================
# 2. LOC LOG KHONG CAN THIET
# ==========================================

NOISE_KEYWORDS = [
    "PAM: Login session",
    "Successful sudo to ROOT",
    "Apparmor DENIED",
    "Wazuh agent started",
    "Wazuh server started",
    "SURICATA HTTP",
    "SURICATA Applayer",
    "SURICATA TCP",
    "SURICATA Stream",
    "unix_chkpwd",
    "PAM: User login failed",
    "sshd: authentication",
    "sshd: Attempt to login",
]


# ==========================================
# 3. KHUYEN NGHI SOC ANALYST L1
# ==========================================

ADVICE = {
    "nmap": (
        "Xác minh IP nguồn, phạm vi quét và "
        "hoạt động có được cấp phép không."
    ),

    "sqli": (
        "Đối chiếu HTTP request, phản hồi ứng dụng "
        "và dấu hiệu truy xuất dữ liệu bất thường."
    ),

    "xss": (
        "Kiểm tra payload, phản hồi HTTP và "
        "khả năng JavaScript thực thi trên trình duyệt."
    ),

    "ssh": (
        "Kiểm tra đăng nhập SSH thất bại/thành công "
        "và các tài khoản bị nhắm tới."
    ),

    "syn": (
        "Kiểm tra tần suất TCP SYN, trạng thái "
        "kết nối và tình trạng dịch vụ đích."
    ),

    "react": (
        "Đối chiếu payload React, log ứng dụng và "
        "dấu hiệu thực thi lệnh; chuyển L2 nếu nghi có RCE."
    ),

    "grafana": (
        "Kiểm tra đường dẫn yêu cầu, phản hồi HTTP "
        "và khả năng lộ tệp nhạy cảm."
    ),

    "php": (
        "Kiểm tra payload, log Apache/PHP, tài nguyên "
        "máy chủ và dấu hiệu thực thi lệnh."
    ),

    "defender": (
        "Xác minh tên phát hiện, đường dẫn tệp "
        "và kết quả cách ly/xử lý của Defender."
    ),
}

DEFAULT_ADVICE = (
    "Xác minh cảnh báo và đối chiếu log liên quan "
    "trước khi đánh giá ảnh hưởng hoặc chuyển cấp."
)


# ==========================================
# 4. NHAN DIEN THEO WAZUH RULE
# ==========================================

RULE_CATEGORIES = {
    "100001": "nmap",

    "100003": "syn",
    "100009": "syn",

    "100007": "ssh",
    "5758": "ssh",
    "2502": "ssh",
    "5763": "ssh",

    "100010": "react",
    "100011": "react",

    "100012": "php",
    "100013": "grafana",

    "62123": "defender",
    "62124": "defender",
}


# ==========================================
# 5. NHAN DIEN THEO SURICATA SID
# ==========================================

SID_CATEGORIES = {
    "1000003": "nmap",

    "1000004": "syn",
    "1000005": "syn",

    "1000006": "php",
    "1000007": "grafana",

    "100043799": "grafana",
    "100043800": "php",

    "2066027": "react",
    "2066197": "react",

    "2034629": "grafana",

    "2017337": "sqli",
    "2053467": "sqli",
    "2016935": "sqli",

    "2009714": "xss",
}


# ==========================================
# 6. HAM XU LY DU LIEU
# ==========================================

def dictionary(value):
    if isinstance(value, dict):
        return value
    return {}


def get_field(alert, *keys):
    data = dictionary(alert.get("data"))
    sur = dictionary(data.get("suricata"))

    for key in keys:
        for source in (data, sur):
            value = source.get(key)

            if value not in (None, "", []):
                return value

    return None


def get_windows_field(alert, *keys):
    data = dictionary(alert.get("data"))
    win = dictionary(data.get("win"))

    sources = (
        dictionary(win.get("eventdata")),
        dictionary(win.get("event_data")),
        dictionary(data.get("eventdata")),
        win,
        data,
    )

    wanted = {
        re.sub(r"[\s_-]", "", str(k)).lower()
        for k in keys
    }

    for source in sources:
        for key, value in source.items():
            normalized = re.sub(
                r"[\s_-]", "", str(key)
            ).lower()

            if (
                normalized in wanted
                and value not in (None, "", [])
            ):
                return str(value)

    return None


# ==========================================
# 7. DINH DANG THOI GIAN UTC+7
# ==========================================

def format_time(value):
    if not value:
        return None

    try:
        raw = str(value)

        if (
            len(raw) >= 5
            and raw[-5] in "+-"
            and raw[-3] != ":"
        ):
            raw = raw[:-2] + ":" + raw[-2:]

        dt = datetime.fromisoformat(
            raw.replace("Z", "+00:00")
        )

        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)

        return (
            dt.astimezone(VN_TZ).strftime(
                "%d/%m/%Y %H:%M:%S"
            )
            + " (UTC+7)"
        )

    except (ValueError, TypeError):
        return str(value)


# ==========================================
# 8. PHAN LOAI MUC DO
# ==========================================

def severity(level):
    if level >= 14:
        return "🔴", "CRITICAL"

    if level >= 12:
        return "🟠", "HIGH"

    if level >= 7:
        return "🟡", "MEDIUM"

    return "🔵", "LOW"


# ==========================================
# 9. XAC DINH THIET BI PHAT HIEN
# ==========================================

def detection_source(alert):
    agent = dictionary(alert.get("agent"))
    rule = dictionary(alert.get("rule"))
    data = dictionary(alert.get("data"))

    name = str(
        agent.get("name", "")
    ).lower().strip()

    desc = str(
        rule.get("description", "")
    ).lower()

    rid = str(rule.get("id", ""))

    if (
        rid in ("62123", "62124")
        or "windows defender" in desc
    ):
        return "Microsoft Defender"

    if name == "ips":
        return "Suricata IPS"

    if name == "ids":
        return "Suricata IDS"

    if (
        "suricata" in data
        or "suricata" in desc
    ):
        return "Suricata IDS/IPS"

    return "Wazuh Agent"


# ==========================================
# 10. LAY SURICATA SID VA ACTION
# ==========================================

def suricata_alert(alert):
    data = dictionary(alert.get("data"))
    sur = dictionary(data.get("suricata"))

    block = (
        dictionary(sur.get("alert"))
        or dictionary(data.get("alert"))
    )

    sid = (
        block.get("signature_id")
        or get_field(alert, "signature_id")
    )

    if sid in (None, ""):
        sid = None
    else:
        sid = str(sid)

    return block, sid


# ==========================================
# 11. TRANG THAI CHAN
# ==========================================

def action_status(alert, source):
    rule_id = str(
        dictionary(
            alert.get("rule")
        ).get("id", "")
    )

    if source == "Microsoft Defender":
        if rule_id == "62124":
            return (
                "Defender ghi nhận hành động xử lý",
                False,
            )

        return (
            "Đã phát hiện; cần xác minh kết quả xử lý",
            False,
        )

    block, _ = suricata_alert(alert)

    action = str(
        block.get("action", "")
    ).lower()

    if action in ("blocked", "drop", "dropped"):
        return (
            "DROP – Đã chặn gói tin khớp rule",
            True,
        )

    if action in ("allowed", "pass"):
        return (
            "ALERT/PASS – Chưa chặn gói tin",
            False,
        )

    return (
        "Đã ghi nhận; chưa xác minh hành động chặn",
        False,
    )


# ==========================================
# 12. PHAN LOAI CANH BAO
# ==========================================

def categorize(alert, sid, source):
    rule = dictionary(alert.get("rule"))

    rid = str(rule.get("id", ""))

    block, _ = suricata_alert(alert)

    content = (
        str(rule.get("description", ""))
        + " "
        + str(block.get("signature", ""))
    ).lower()

    if source == "Microsoft Defender":
        return "defender"

    # C2 va Cross-VLAN khong co khuyen nghi rieng

    if re.search(
        r"\bc2\b|meterpreter|pivot|"
        r"lateral movement|cross.vlan|inter.vlan",
        content
    ):
        return None

    if rid in RULE_CATEGORIES:
        return RULE_CATEGORIES[rid]

    if sid in SID_CATEGORIES:
        return SID_CATEGORIES[sid]

    patterns = (
        (
            "react",
            r"react2shell|cve-2025-55182"
        ),
        (
            "grafana",
            r"grafana|cve-2021-43798"
        ),
        (
            "php",
            r"php2shell|cve-2026-109618|"
            r"cve-2026-109619"
        ),
        (
            "syn",
            r"syn[ -]?flood|syn[ -]?dos"
        ),
        (
            "ssh",
            r"ssh brute|brute[ -]?force|"
            r"authentication attempts exceeded|"
            r"user missed the password"
        ),
        (
            "sqli",
            r"sql injection|\bsqli\b"
        ),
        (
            "xss",
            r"reflected xss|cross[ -]?site scripting|"
            r"\bxss\b"
        ),
        (
            "nmap",
            r"nmap|port[ -]?scan|network scan"
        ),
        (
            "defender",
            r"windows defender|\beicar\b"
        ),
    )

    for category, pattern in patterns:
        if re.search(pattern, content):
            return category

    return None


# ==========================================
# 13. DINH DANG DIA CHI IP
# ==========================================

def endpoint(ip, port=None):
    if ip in (None, ""):
        return None

    value = str(ip)

    if port not in (None, ""):
        value += ":" + str(port)

    return (
        "<code>"
        + escape(value, quote=True)
        + "</code>"
    )


# ==========================================
# 14. TAO NOI DUNG TELEGRAM
# ==========================================


# ==========================================
# SOC HEALTH MONITORING
# ==========================================

def build_health_message(alert):
    rule = dictionary(alert.get("rule"))
    agent = dictionary(alert.get("agent"))

    rid = str(rule.get("id", ""))
    level = int(rule.get("level", 0))
    name = str(agent.get("name", "Unknown"))
    ip = str(agent.get("ip") or "N/A")

    states = {
        "100014": (
            "🔴", "AGENT DISCONNECTED",
            "Agent mất kết nối với Wazuh Manager.",
            "Kiểm tra kết nối mạng và dịch vụ Wazuh Agent."
        ),
        "100015": (
            "🔴", "AGENT STOPPED",
            "Gián đoạn thu thập log từ Agent.",
            "Kiểm tra trạng thái dịch vụ Wazuh Agent."
        ),
        "100016": (
            "🟢", "AGENT STARTED",
            "Agent đã khởi động.",
            "Xác minh Agent đã Active và tiếp tục gửi log."
        ),
    }


    states.update({
        "100017": (
            "🔴", "SURICATA DOWN",
            "Gián đoạn chức năng phát hiện hoặc ngăn chặn xâm nhập.",
            "Kiểm tra trạng thái Suricata và nhật ký systemd."
        ),
        "100018": (
            "🟢", "SURICATA RECOVERED",
            "Dịch vụ Suricata đã hoạt động trở lại.",
            "Xác minh khả năng giám sát và ghi log của Suricata."
        ),
    })


    states.update({
        "100019": (
            "🟡", "DISK WARNING",
            "Phân vùng hệ thống đã sử dụng 80-89%.",
            "Kiểm tra dung lượng log và dữ liệu không cần thiết."
        ),
        "100020": (
            "🟠", "DISK HIGH",
            "Phân vùng hệ thống đã sử dụng 90-99%.",
            "Kiểm tra và giải phóng dung lượng an toàn."
        ),
        "100021": (
            "🔴", "DISK FULL",
            "Phân vùng hệ thống đã sử dụng 100%.",
            "Kiểm tra ngay khả năng ghi log và hoạt động dịch vụ."
        ),
    })


    states.update({
        "100022": (
            "🔴", "LOG STALE",
            "Log Suricata không được cập nhật quá 120 giây.",
            "Kiểm tra engine Suricata, quyền ghi log và dung lượng ổ đĩa."
        ),
        "100023": (
            "🟢", "LOG RECOVERED",
            "Log Suricata đã được cập nhật trở lại.",
            "Xác minh khả năng thu thập log của Wazuh."
        ),
    })

    icon, status, impact, advice = states.get(
        rid,
        ("🟡", "HEALTH WARNING",
         "Hệ thống có sự kiện vận hành.",
         "Kiểm tra dịch vụ và nhật ký liên quan.")
    )

    desc = str(rule.get("description", "Health event"))
    timestamp = format_time(alert.get("timestamp")) or "N/A"

    lines = [
        "🛠 <b>SOC HEALTH ALERT</b>",
        f"{icon} <b>{status} · Level {level}</b>",
        "",
        f"🚨 <b>{escape(desc)}</b>",
        "",
        f"💻 <b>Máy:</b> {escape(name)}",
        f"🌐 <b>IP:</b> <code>{escape(ip)}</code>",
        f"⏱ <b>Thời gian:</b> {escape(timestamp)}",
        "🖥 <b>Phát hiện:</b> Wazuh",
        f"🔢 <b>Wazuh Rule:</b> <code>{escape(rid)}</code>",
        "",
        f"⚠️ <b>Ảnh hưởng:</b> {escape(impact)}",
        "",
        "📋 <b>Khuyến nghị · SOC Analyst L1</b>",
        escape(advice),
    ]

    log_file = dictionary(alert.get("data")).get("log_file", "")

    if log_file:
        lines.append(
            "📁 <b>File log:</b> " + endpoint(log_file)
        )

    key = json.dumps(
        ["soc_health", str(agent.get("id", name)), rid, str(log_file)],
        ensure_ascii=False
    )

    return "\n".join(lines), key, desc


def build_message(alert):
    if "soc_health" in dictionary(alert.get("rule")).get("groups", []):
        return build_health_message(alert)

    rule = dictionary(alert.get("rule"))
    agent = dictionary(alert.get("agent"))

    description = str(
        rule.get(
            "description",
            "Không có mô tả"
        )
    )

    rule_id = str(
        rule.get("id", "N/A")
    )

    try:
        level = int(rule.get("level", 0))
    except (ValueError, TypeError):
        level = 0

    icon, label = severity(level)

    source = detection_source(alert)

    status, is_drop = action_status(
        alert, source
    )

    _, sid = suricata_alert(alert)

    category = categorize(
        alert, sid, source
    )

    advice = ADVICE.get(
        category,
        DEFAULT_ADVICE
    )

    src_ip = get_field(
        alert,
        "src_ip",
        "srcip",
        "source_ip",
        "src"
    )

    dst_ip = get_field(
        alert,
        "dest_ip",
        "dst_ip",
        "dstip",
        "dest"
    )

    dst = endpoint(
        dst_ip,
        get_field(
            alert,
            "dest_port",
            "dst_port",
            "dstport"
        )
    )

    src = endpoint(src_ip)

    # Telegram khong ho tro badge goc phai
    # Nen hien Severity o dong thu hai

    lines = [
        "🛡 <b>SOC SECURITY ALERT</b>",

        f"{icon} <b>{label} · Level {level}</b>",

        "",

        (
            "🚨 <b>"
            + escape(description, quote=True)
            + "</b>"
        ),

        "",

        (
            "🛡 <b>Hành động:</b> "
            + escape(status, quote=True)
        ),
    ]

    # Thong tin may tram Windows Defender

    if source == "Microsoft Defender":
        agent_name = agent.get("name")
        agent_ip = agent.get("ip")

        if agent_name:
            lines.append(
                "💻 <b>Máy phát hiện:</b> "
                + endpoint(agent_name)
            )

        if agent_ip:
            lines.append(
                "🎯 <b>IP máy trạm:</b> "
                + endpoint(agent_ip)
            )

    # IP dich cua canh bao mang

    elif dst:
        lines.append(
            "🎯 <b>IP đích:</b> " + dst
        )

    if src:
        lines.append(
            "🌐 <b>IP nguồn:</b> " + src
        )

    timestamp = format_time(
        alert.get("timestamp")
    )

    if timestamp:
        lines.append(
            "⏱ <b>Thời gian:</b> "
            + escape(timestamp, quote=True)
        )

    lines.append(
        "🖥 <b>Phát hiện:</b> "
        + escape(source, quote=True)
    )

    if sid:
        lines.append(
            "🔎 <b>Suricata SID:</b> "
            "<code>"
            + escape(sid, quote=True)
            + "</code>"
        )

    lines.append(
        "🔢 <b>Wazuh Rule:</b> "
        "<code>"
        + escape(rule_id, quote=True)
        + "</code>"
    )

    # MITRE ATT&CK

    mitre = dictionary(
        rule.get("mitre")
    )

    mitre_ids = mitre.get("id") or []
    names = mitre.get("technique") or []

    if isinstance(mitre_ids, str):
        mitre_ids = [mitre_ids]

    if isinstance(names, str):
        names = [names]

    if mitre_ids:
        parts = []

        for index, mitre_id in enumerate(mitre_ids):
            part = escape(
                str(mitre_id),
                quote=True
            )

            if (
                index < len(names)
                and names[index]
            ):
                part += (
                    " ("
                    + escape(
                        str(names[index]),
                        quote=True
                    )
                    + ")"
                )

            parts.append(part)

        lines.append(
            "🧭 <b>MITRE ATT&amp;CK:</b> "
            + ", ".join(parts)
        )

    # Windows Defender

    if source == "Microsoft Defender":
        fields = (
            (
                "🦠",
                "Mối đe dọa",
                ("threatName", "threat_name", "threat")
            ),
            (
                "📁",
                "Đường dẫn",
                ("path", "threatPath", "filePath", "resource")
            ),
            (
                "⚙️",
                "Tiến trình",
                ("processName", "processPath")
            ),
        )

        for emoji, title, keys in fields:
            value = get_windows_field(
                alert, *keys
            )

            if value:
                lines.append(
                    f"{emoji} <b>{title}:</b> "
                    f"<code>"
                    f"{escape(value, quote=True)}"
                    f"</code>"
                )

    # Khuyen nghi theo loai tan cong

    lines.extend([
        "",
        "📋 <b>Khuyến nghị · SOC Analyst L1</b>",
        escape(advice, quote=True),
    ])

    # Luu y ve DROP

    if is_drop:
        lines.extend([
            "",
            (
                "ℹ️ <i>DROP xác nhận gói tin "
                "khớp rule bị chặn; chưa chứng minh "
                "toàn bộ cuộc tấn công đã bị "
                "ngăn chặn.</i>"
            )
        ])

    # Khoa chong spam 5 phut

    spam_key = json.dumps(
        [
            str(
                agent.get(
                    "id",
                    agent.get("name", "")
                )
            ),

            rule_id,

            str(src_ip or ""),
            str(dst_ip or ""),

            str(
                get_windows_field(
                    alert,
                    "threatName",
                    "threat_name"
                ) or ""
            ),
        ],

        ensure_ascii=False,
    )

    return "\n".join(lines), spam_key, description


# ==========================================
# 15. CACHE CHONG GUI TRUNG
# ==========================================

def read_cache(file_obj, now):
    file_obj.seek(0)
    entries = {}

    for line in file_obj:
        try:
            key, saved_time = line.rstrip(
                "\n"
            ).rsplit("||", 1)

            epoch = float(saved_time)

            if 0 <= now - epoch < CACHE_TTL:
                entries[key] = epoch

        except (TypeError, ValueError):
            continue

    return entries


# ==========================================
# 16. GUI TELEGRAM
# ==========================================

def send_telegram(alert_path):
    with open(
        alert_path,
        "r",
        encoding="utf-8"
    ) as file_obj:
        alert = json.load(file_obj)

    rule = dictionary(
        alert.get("rule")
    )

    description = str(
        rule.get("description", "")
    )

    # Bo qua noise

    is_health = "soc_health" in rule.get("groups", [])

    if not is_health and any(
        word.lower() in description.lower()
        for word in NOISE_KEYWORDS
    ):
        print(
            "Bỏ qua log nhiễu:",
            description
        )
        return

    # Chi gui Level >= 7

    if (
        int(rule.get("level", 0))
        < MIN_TELEGRAM_LEVEL
    ):
        print(
            "Bỏ qua cảnh báo dưới Level 7:",
            description
        )
        return

    if not BOT_TOKEN or not CHAT_ID:
        raise ValueError(
            "Chưa điền BOT_TOKEN hoặc CHAT_ID"
        )

    message, key, _ = build_message(alert)

    with open(
        CACHE_FILE,
        "a+",
        encoding="utf-8"
    ) as cache:

        fcntl.flock(
            cache,
            fcntl.LOCK_EX
        )

        try:
            entries = read_cache(
                cache,
                time.time()
            )

            if key in entries:
                print(
                    "Bỏ qua cảnh báo trùng "
                    "trong 5 phút"
                )
                return

            url = (
                "https://api.telegram.org/bot"
                + BOT_TOKEN
                + "/sendMessage"
            )

            payload = urllib.parse.urlencode({
                "chat_id": CHAT_ID,
                "text": message,
                "parse_mode": "HTML",
                "disable_web_page_preview": "true",
            }).encode("utf-8")

            request = urllib.request.Request(
                url,
                data=payload,
                method="POST",
            )

            with urllib.request.urlopen(
                request,
                context=ssl.create_default_context(),
                timeout=10,
            ) as response:

                result = json.loads(
                    response.read().decode("utf-8")
                )

            if not result.get("ok"):
                raise RuntimeError(
                    "Telegram API chưa xác nhận gửi thành công"
                )

            # Chi cap nhat cache sau khi gui thanh cong

            entries[key] = time.time()

            cache.seek(0)
            cache.truncate()

            for item_key, timestamp in entries.items():
                cache.write(
                    item_key
                    + "||"
                    + str(timestamp)
                    + "\n"
                )

            cache.flush()

            print(
                "Gửi Telegram thành công"
            )

        finally:
            fcntl.flock(
                cache,
                fcntl.LOCK_UN
            )


# ==========================================
# 17. MAIN
# ==========================================

def main():
    # Wazuh truyen duong dan alert JSON o sys.argv[1]
    # Co the kem cac tham so api_key, hook_url, ...
    if len(sys.argv) < 2:
        print(
            "Thieu duong dan alert JSON",
            file=sys.stderr
        )
        return 2

    try:
        send_telegram(sys.argv[1])

    except Exception as exc:
        print(
            "Loi Telegram:",
            exc,
            file=sys.stderr
        )
        return 1

    return 0


if __name__ == "__main__":
    sys.exit(main())
