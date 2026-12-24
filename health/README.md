# Health Monitoring (chức năng bổ trợ)

Theo dõi tình trạng hoạt động của Mini SOC. Không phát hiện hay chặn tấn công.

| Tệp | Đặt tại | Máy |
|---|---|---|
| `*_rules.xml` | `/var/ossec/etc/rules/` | Wazuh |
| `wazuh-health-check` | `/usr/local/sbin/` | Wazuh |
| `wazuh-health.service`, `wazuh-health.timer` | `/etc/systemd/system/` | Wazuh |
| `soc-health-check` | `/usr/local/sbin/` | IDS, IPS |
| `soc-health.service`, `soc-health.timer` | `/etc/systemd/system/` | IDS, IPS |

## Luật Wazuh
| Rule | Level | Sự kiện |
|---|---|---|
| 100015 | 8 | Agent dừng |
| 100016 | 7 | Agent khởi động |
| 100017 | 10 | Suricata dừng |
| 100018 | 7 | Suricata chạy lại |
| 100019 | 7 | Phân vùng gốc 80–89% |
| 100020 | 10 | Phân vùng gốc 90–99% |
| 100021 | 12 | Phân vùng gốc 100% |
| 100022 | 8 | Log Suricata không cập nhật quá 120 giây |
| 100023 | 7 | Log Suricata cập nhật lại |
| 100024 | 8 | Agent mất kết nối |

## Cài đặt
- Đặt quyền thực thi cho hai script.
- Tạo thư mục trạng thái: `/var/lib/soc-health` (IDS, IPS), `/var/lib/wazuh-health` (Wazuh).
- Bật timer: `systemctl enable --now soc-health.timer` (IDS, IPS), `systemctl enable --now wazuh-health.timer` (Wazuh).
- Wazuh Agent trên IDS, IPS cần thu thập `/var/log/soc-health.json` (định dạng `json`).
- Wazuh Agent trên các máy Linux cần chạy lệnh `df -P` mỗi 360 giây.

`wazuh-health-check` đọc `BOT_TOKEN`, `CHAT_ID` từ `/var/ossec/integrations/custom-telegram.py`
và gửi thẳng tới Telegram, nên vẫn báo được khi Wazuh Manager dừng.
