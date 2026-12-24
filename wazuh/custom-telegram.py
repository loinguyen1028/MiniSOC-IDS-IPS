#!/usr/bin/env python3
"""Gửi cảnh báo Wazuh qua Telegram cho mô hình Mini SOC."""

import fcntl
import json
import re
import ssl
import sys
import time
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone
from html import escape

# ==========================================
# 1. CAU HINH TELEGRAM
# ==========================================

# Dien token va chat ID tren may Wazuh. KHONG dua gia tri that len Git.
# Giu dang hang chuoi: wazuh-health-check doc hai bien nay bang AST.
BOT_TOKEN = ""
CHAT_ID = ""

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
# 4. NHAN DIEN THEO WAZUH RULE (khop wazuh/local_rules.xml)
# ==========================================

RULE_CATEGORIES = {
    "100001": "nmap",
    "100003": "nmap",

    "100004": "syn",
    "100005": "syn",

    "100006": "sqli",
    "100007": "sqli",
    "100008": "sqli",

    "100009": "xss",

    "100010": "ssh",
    "5758": "ssh",
    "2502": "ssh",
    "5763": "ssh",

    "100011": "react",
    "100012": "react",

    "100013": "php",
    "100014": "grafana",

    "62123": "defender",
    "62124": "defender",
}

# ==========================================
# 5. NHAN DIEN THEO SURICATA SID VA TU KHOA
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

# C2 va Cross-VLAN khong co khuyen nghi rieng
NO_ADVICE_PATTERN = (
    r"\bc2\b|meterpreter|pivot|"
    r"lateral movement|cross.vlan|inter.vlan"
)

CATEGORY_PATTERNS = (
    ("react", r"react2shell|cve-2025-55182"),
    ("grafana", r"grafana|cve-2021-43798"),
    ("php", r"php2shell|cve-2026-109618|cve-2026-109619"),
    ("syn", r"syn[ -]?flood|syn[ -]?dos"),
    (
        "ssh",
        (
            r"ssh brute|brute[ -]?force|"
            r"authentication attempts exceeded|"
            r"user missed the password"
        ),
    ),
    ("sqli", r"sql injection|\bsqli\b"),
    ("xss", r"reflected xss|cross[ -]?site scripting|\bxss\b"),
    ("nmap", r"nmap|port[ -]?scan|network scan"),
    ("defender", r"windows defender|\beicar\b"),
)

# ==========================================
# 6. TRANG THAI HEALTH MONITORING (BO TRO)
# ==========================================

HEALTH_STATES = {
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
    "100024": (
        "🔴", "AGENT DISCONNECTED",
        "Agent mất kết nối với Wazuh Manager.",
        "Kiểm tra kết nối mạng và dịch vụ Wazuh Agent."
    ),
}

DEFAULT_HEALTH_STATE = (
    "🟡", "HEALTH WARNING",
    "Hệ thống có sự kiện vận hành.",
    "Kiểm tra dịch vụ và nhật ký liên quan.",
)

DEFENDER_FIELDS = (
    ("🦠", "Mối đe dọa", ("threatName", "threat_name", "threat")),
    ("📁", "Đường dẫn", ("path", "threatPath", "filePath", "resource")),
    ("⚙️", "Tiến trình", ("processName", "processPath")),
)

DROP_NOTE = (
    "ℹ️ <i>DROP xác nhận gói tin khớp rule bị chặn; "
    "chưa chứng minh toàn bộ cuộc tấn công đã bị ngăn chặn.</i>"
)


# ==========================================
# 7. HAM XU LY DU LIEU
# ==========================================
def dictionary(value):
    """Trả về value nếu là dict, ngược lại trả về dict rỗng."""
    if isinstance(value, dict):
        return value
    return {}


def get_field(alert, *keys):
    """Lấy trường đầu tiên có giá trị trong data hoặc data.suricata."""
    data = dictionary(alert.get("data"))
    sur = dictionary(data.get("suricata"))

    for key in keys:
        for source in (data, sur):
            value = source.get(key)
            if value not in (None, "", []):
                return value

    return None


def normalize_key(key):
    """Bỏ khoảng trắng, gạch dưới, gạch ngang và đổi sang chữ thường."""
    return re.sub(r"[\s_-]", "", str(key)).lower()


def get_windows_field(alert, *keys):
    """Lấy trường sự kiện Windows, không phân biệt cách viết tên khóa."""
    data = dictionary(alert.get("data"))
    win = dictionary(data.get("win"))
    sources = (
        dictionary(win.get("eventdata")),
        dictionary(win.get("event_data")),
        dictionary(data.get("eventdata")),
        win,
        data,
    )
    wanted = {normalize_key(key) for key in keys}

    for source in sources:
        for key, value in source.items():
            if normalize_key(key) in wanted and value not in (None, "", []):
                return str(value)

    return None


def format_time(value):
    """Đổi thời gian ISO 8601 sang giờ Việt Nam (UTC+7)."""
    if not value:
        return None

    try:
        raw = str(value)
        if len(raw) >= 5 and raw[-5] in "+-" and raw[-3] != ":":
            raw = raw[:-2] + ":" + raw[-2:]

        dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)

        return dt.astimezone(VN_TZ).strftime("%d/%m/%Y %H:%M:%S") + " (UTC+7)"

    except (ValueError, TypeError):
        return str(value)


def endpoint(ip, port=None):
    """Định dạng IP[:cổng] trong thẻ code của Telegram."""
    if ip in (None, ""):
        return None

    value = str(ip)
    if port not in (None, ""):
        value += ":" + str(port)

    return "<code>" + escape(value, quote=True) + "</code>"


# ==========================================
# 8. PHAN LOAI CANH BAO
# ==========================================
def severity(level):
    """Đổi Wazuh Level thành biểu tượng và nhãn mức độ."""
    if level >= 14:
        return "🔴", "CRITICAL"

    if level >= 12:
        return "🟠", "HIGH"

    if level >= 7:
        return "🟡", "MEDIUM"

    return "🔵", "LOW"


def rule_level(rule):
    """Đọc Level của luật, trả về 0 nếu không hợp lệ."""
    try:
        return int(rule.get("level", 0))
    except (ValueError, TypeError):
        return 0


def detection_source(alert):
    """Xác định thành phần phát hiện: Defender, IPS, IDS hoặc Agent."""
    agent = dictionary(alert.get("agent"))
    rule = dictionary(alert.get("rule"))
    data = dictionary(alert.get("data"))

    name = str(agent.get("name", "")).lower().strip()
    desc = str(rule.get("description", "")).lower()
    rid = str(rule.get("id", ""))

    if rid in ("62123", "62124") or "windows defender" in desc:
        return "Microsoft Defender"

    if name == "ips":
        return "Suricata IPS"

    if name == "ids":
        return "Suricata IDS"

    if "suricata" in data or "suricata" in desc:
        return "Suricata IDS/IPS"

    return "Wazuh Agent"


def suricata_alert(alert):
    """Trả về khối alert của Suricata và SID dạng chuỗi (hoặc None)."""
    data = dictionary(alert.get("data"))
    sur = dictionary(data.get("suricata"))
    block = dictionary(sur.get("alert")) or dictionary(data.get("alert"))
    sid = block.get("signature_id") or get_field(alert, "signature_id")

    if sid in (None, ""):
        return block, None

    return block, str(sid)


def defender_status(rule_id):
    """Trả về trạng thái xử lý của Microsoft Defender."""
    if rule_id == "62124":
        return "Defender ghi nhận hành động xử lý", False

    return "Đã phát hiện; cần xác minh kết quả xử lý", False


def action_status(alert, source):
    """Trả về mô tả hành động và cờ cho biết gói tin đã bị DROP."""
    if source == "Microsoft Defender":
        rule = dictionary(alert.get("rule"))
        return defender_status(str(rule.get("id", "")))

    block, _ = suricata_alert(alert)
    action = str(block.get("action", "")).lower()

    if action in ("blocked", "drop", "dropped"):
        return "DROP – Đã chặn gói tin khớp rule", True

    if action in ("allowed", "pass"):
        return "ALERT/PASS – Chưa chặn gói tin", False

    return "Đã ghi nhận; chưa xác minh hành động chặn", False


def match_category(content):
    """Phân loại theo từ khóa trong mô tả luật và chữ ký."""
    for category, pattern in CATEGORY_PATTERNS:
        if re.search(pattern, content):
            return category

    return None


def categorize(alert, sid, source):
    """Phân loại tấn công theo Rule ID, Suricata SID rồi tới từ khóa."""
    if source == "Microsoft Defender":
        return "defender"

    rule = dictionary(alert.get("rule"))
    rid = str(rule.get("id", ""))
    block, _ = suricata_alert(alert)
    content = (
        str(rule.get("description", ""))
        + " "
        + str(block.get("signature", ""))
    ).lower()

    if re.search(NO_ADVICE_PATTERN, content):
        return None

    if rid in RULE_CATEGORIES:
        return RULE_CATEGORIES[rid]

    if sid in SID_CATEGORIES:
        return SID_CATEGORIES[sid]

    return match_category(content)


# ==========================================
# 9. NOI DUNG HEALTH ALERT
# ==========================================
def build_health_message(alert):
    """Tạo nội dung, khóa chống trùng và mô tả cho Health Alert."""
    rule = dictionary(alert.get("rule"))
    agent = dictionary(alert.get("agent"))

    rid = str(rule.get("id", ""))
    level = int(rule.get("level", 0))
    name = str(agent.get("name", "Unknown"))
    ip = str(agent.get("ip") or "N/A")
    desc = str(rule.get("description", "Health event"))
    timestamp = format_time(alert.get("timestamp")) or "N/A"
    log_file = dictionary(alert.get("data")).get("log_file", "")

    icon, status, impact, advice = HEALTH_STATES.get(
        rid, DEFAULT_HEALTH_STATE
    )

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

    if log_file:
        lines.append("📁 <b>File log:</b> " + endpoint(log_file))

    key = json.dumps(
        ["soc_health", str(agent.get("id", name)), rid, str(log_file)],
        ensure_ascii=False,
    )

    return "\n".join(lines), key, desc


# ==========================================
# 10. NOI DUNG SECURITY ALERT
# ==========================================
def header_lines(description, level, status):
    """Tạo phần đầu: mức độ, mô tả luật và hành động."""
    icon, label = severity(level)

    # Telegram khong ho tro badge goc phai, nen Severity o dong thu hai
    return [
        "🛡 <b>SOC SECURITY ALERT</b>",
        f"{icon} <b>{label} · Level {level}</b>",
        "",
        "🚨 <b>" + escape(description, quote=True) + "</b>",
        "",
        "🛡 <b>Hành động:</b> " + escape(status, quote=True),
    ]


def target_lines(alert, source, dst_ip):
    """Tạo dòng máy trạm (Defender) hoặc IP đích (cảnh báo mạng)."""
    if source != "Microsoft Defender":
        port = get_field(alert, "dest_port", "dst_port", "dstport")
        dst = endpoint(dst_ip, port)
        return ["🎯 <b>IP đích:</b> " + dst] if dst else []

    agent = dictionary(alert.get("agent"))
    lines = []

    if agent.get("name"):
        lines.append(
            "💻 <b>Máy phát hiện:</b> " + endpoint(agent.get("name"))
        )

    if agent.get("ip"):
        lines.append("🎯 <b>IP máy trạm:</b> " + endpoint(agent.get("ip")))

    return lines


def detection_lines(alert, source, src_ip, sid, rule_id):
    """Tạo các dòng IP nguồn, thời gian, nơi phát hiện, SID và Rule ID."""
    lines = []
    src = endpoint(src_ip)
    timestamp = format_time(alert.get("timestamp"))

    if src:
        lines.append("🌐 <b>IP nguồn:</b> " + src)

    if timestamp:
        lines.append("⏱ <b>Thời gian:</b> " + escape(timestamp, quote=True))

    lines.append("🖥 <b>Phát hiện:</b> " + escape(source, quote=True))

    if sid:
        lines.append(
            "🔎 <b>Suricata SID:</b> <code>"
            + escape(sid, quote=True)
            + "</code>"
        )

    lines.append(
        "🔢 <b>Wazuh Rule:</b> <code>"
        + escape(rule_id, quote=True)
        + "</code>"
    )

    return lines


def as_list(value):
    """Đưa giá trị đơn hoặc rỗng về dạng danh sách."""
    if isinstance(value, str):
        return [value] if value else []
    return value or []


def mitre_lines(rule):
    """Tạo dòng MITRE ATT&CK, kèm tên kỹ thuật nếu có."""
    mitre = dictionary(rule.get("mitre"))
    names = as_list(mitre.get("technique"))
    parts = []

    for index, mitre_id in enumerate(as_list(mitre.get("id"))):
        part = escape(str(mitre_id), quote=True)

        if index < len(names) and names[index]:
            part += " (" + escape(str(names[index]), quote=True) + ")"

        parts.append(part)

    if not parts:
        return []

    return ["🧭 <b>MITRE ATT&amp;CK:</b> " + ", ".join(parts)]


def defender_lines(alert, source):
    """Tạo các dòng mối đe dọa, đường dẫn và tiến trình của Defender."""
    if source != "Microsoft Defender":
        return []

    lines = []

    for emoji, title, keys in DEFENDER_FIELDS:
        value = get_windows_field(alert, *keys)

        if value:
            lines.append(
                f"{emoji} <b>{title}:</b> "
                f"<code>{escape(value, quote=True)}</code>"
            )

    return lines


def security_key(alert, rule_id, src_ip, dst_ip):
    """Tạo khóa chống gửi trùng cho cảnh báo bảo mật."""
    agent = dictionary(alert.get("agent"))
    threat = get_windows_field(alert, "threatName", "threat_name")

    return json.dumps(
        [
            str(agent.get("id", agent.get("name", ""))),
            rule_id,
            str(src_ip or ""),
            str(dst_ip or ""),
            str(threat or ""),
        ],
        ensure_ascii=False,
    )


def build_message(alert):
    """Tạo nội dung Telegram, khóa chống trùng và mô tả cảnh báo."""
    if "soc_health" in dictionary(alert.get("rule")).get("groups", []):
        return build_health_message(alert)

    rule = dictionary(alert.get("rule"))
    description = str(rule.get("description", "Không có mô tả"))
    rule_id = str(rule.get("id", "N/A"))

    source = detection_source(alert)
    status, is_drop = action_status(alert, source)
    _, sid = suricata_alert(alert)
    advice = ADVICE.get(categorize(alert, sid, source), DEFAULT_ADVICE)

    src_ip = get_field(alert, "src_ip", "srcip", "source_ip", "src")
    dst_ip = get_field(alert, "dest_ip", "dst_ip", "dstip", "dest")

    lines = [
        *header_lines(description, rule_level(rule), status),
        *target_lines(alert, source, dst_ip),
        *detection_lines(alert, source, src_ip, sid, rule_id),
        *mitre_lines(rule),
        *defender_lines(alert, source),
        "",
        "📋 <b>Khuyến nghị · SOC Analyst L1</b>",
        escape(advice, quote=True),
    ]

    if is_drop:
        lines.extend(["", DROP_NOTE])

    key = security_key(alert, rule_id, src_ip, dst_ip)

    return "\n".join(lines), key, description


# ==========================================
# 11. CACHE CHONG GUI TRUNG
# ==========================================
def read_cache(file_obj, now):
    """Đọc cache, chỉ giữ các mục còn trong CACHE_TTL giây."""
    file_obj.seek(0)
    entries = {}

    for line in file_obj:
        try:
            key, saved_time = line.rstrip("\n").rsplit("||", 1)
            epoch = float(saved_time)

            if 0 <= now - epoch < CACHE_TTL:
                entries[key] = epoch

        except (TypeError, ValueError):
            continue

    return entries


def write_cache(file_obj, entries):
    """Ghi lại toàn bộ cache."""
    file_obj.seek(0)
    file_obj.truncate()

    for key, saved_time in entries.items():
        file_obj.write(f"{key}||{saved_time}\n")

    file_obj.flush()


# ==========================================
# 12. GUI TELEGRAM
# ==========================================
def skip_reason(rule):
    """Trả về lý do bỏ qua cảnh báo, hoặc None nếu cần gửi."""
    description = str(rule.get("description", ""))
    is_health = "soc_health" in rule.get("groups", [])

    if not is_health and any(
        word.lower() in description.lower() for word in NOISE_KEYWORDS
    ):
        return "Bỏ qua log nhiễu:"

    # Chi gui Level >= 7
    if int(rule.get("level", 0)) < MIN_TELEGRAM_LEVEL:
        return "Bỏ qua cảnh báo dưới Level 7:"

    return None


def post_message(message):
    """Gọi Telegram Bot API, báo lỗi nếu API không trả về ok."""
    url = "https://api.telegram.org/bot" + BOT_TOKEN + "/sendMessage"
    payload = urllib.parse.urlencode({
        "chat_id": CHAT_ID,
        "text": message,
        "parse_mode": "HTML",
        "disable_web_page_preview": "true",
    }).encode("utf-8")
    request = urllib.request.Request(url, data=payload, method="POST")

    with urllib.request.urlopen(
        request, context=ssl.create_default_context(), timeout=10
    ) as response:
        result = json.loads(response.read().decode("utf-8"))

    if not result.get("ok"):
        raise RuntimeError("Telegram API chưa xác nhận gửi thành công")


def send_once(message, key):
    """Gửi tin nếu khóa chưa có trong cache, khóa tệp khi xử lý."""
    with open(CACHE_FILE, "a+", encoding="utf-8") as cache:
        fcntl.flock(cache, fcntl.LOCK_EX)

        try:
            entries = read_cache(cache, time.time())

            if key in entries:
                print("Bỏ qua cảnh báo trùng trong 5 phút")
                return

            post_message(message)

            # Chi cap nhat cache sau khi gui thanh cong
            entries[key] = time.time()
            write_cache(cache, entries)
            print("Gửi Telegram thành công")

        finally:
            fcntl.flock(cache, fcntl.LOCK_UN)


def send_telegram(alert_path):
    """Đọc cảnh báo JSON, lọc và gửi qua Telegram."""
    with open(alert_path, encoding="utf-8") as file_obj:
        alert = json.load(file_obj)

    rule = dictionary(alert.get("rule"))
    reason = skip_reason(rule)

    if reason:
        print(reason, str(rule.get("description", "")))
        return

    if not BOT_TOKEN or not CHAT_ID:
        raise ValueError("Chưa điền BOT_TOKEN hoặc CHAT_ID")

    message, key, _ = build_message(alert)
    send_once(message, key)


# ==========================================
# 13. MAIN
# ==========================================
def main():
    """Điểm vào khi Wazuh Integratord gọi script."""
    # Wazuh truyen duong dan alert JSON o sys.argv[1]
    # Co the kem cac tham so api_key, hook_url, ...
    if len(sys.argv) < 2:
        print("Thieu duong dan alert JSON", file=sys.stderr)
        return 2

    try:
        send_telegram(sys.argv[1])

    except Exception as exc:
        print("Loi Telegram:", exc, file=sys.stderr)
        return 1

    return 0


if __name__ == "__main__":
    sys.exit(main())
