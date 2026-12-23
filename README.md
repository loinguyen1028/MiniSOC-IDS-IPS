# Mini SOC tích hợp IDS/IPS

Đồ án của Nguyễn Huy Hoàng (24810110) và Nguyễn Phước Lợi (24810117).
Giảng viên hướng dẫn: ThS. Nguyễn Thanh Nhã.

## Mô hình
Kali → pfSense → Suricata IPS (inline) → CoreSwitch L3 (VLAN, SPAN) → DMZ / LAN / SOC.
Máy Suricata IDS và Wazuh nằm ở VLAN SOC. Cảnh báo được gửi qua Telegram.
Slips chạy thêm trên máy IDS để phân tích hành vi (đang kiểm thử).

## Cấu trúc
| Thư mục | Nội dung |
|---|---|
| `suricata/` | Luật IPS, IDS và threshold |
| `wazuh/` | Luật Wazuh và script gửi Telegram |
| `slips/` | Cách chạy Slips trên máy IDS |
| `attack/` | Script chạy kịch bản kiểm thử (chỉ dùng trong lab cô lập) |
| `network/` | Cấu hình mạng |
| `docs/` | Báo cáo, SRS, sơ đồ |
| `evidence/` | Minh chứng kết quả |

## Cài đặt
- Luật Suricata: chép vào `/etc/suricata/rules/custom.rules` trên máy tương ứng, `threshold.conf` vào `/etc/suricata/`.
- Luật Wazuh: chép vào `/var/ossec/etc/rules/`.
- Telegram: chép `custom-telegram.py` vào `/var/ossec/integrations/`. Tạo `/var/ossec/etc/telegram.secret`
  (dòng 1 là bot token, dòng 2 là chat ID), quyền `640`, chủ sở hữu `root:wazuh`.

## Lịch sử
Trước khi có repo này, nhóm cấu hình trực tiếp trên các máy ảo của lab.
