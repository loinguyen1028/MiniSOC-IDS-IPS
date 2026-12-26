# Mini SOC tích hợp IDS/IPS

Đồ án của Nguyễn Huy Hoàng (24810110) và Nguyễn Phước Lợi (24810117).
Giảng viên hướng dẫn: ThS. Nguyễn Thanh Nhã.

## Mô hình
<img width="942" height="476" alt="image" src="https://github.com/user-attachments/assets/e0e7d2b3-2d58-4d5a-b67b-f10fec5938fe" />

Kali → Router → pfSense → Suricata IPS (inline) → CoreSwitch L3 (VLAN, SPAN) → DMZ / LAN / SOC.
Máy Suricata IDS và Wazuh nằm ở VLAN SOC. Cảnh báo được gửi qua Telegram.
Slips chạy thêm trên máy IDS để phân tích hành vi. Ngày 25/12/2026, cả ba lần quét cổng thử từ Kali đều được ghi đúng nguồn, đúng loại.

## Cấu trúc
| Thư mục | Nội dung |
|---|---|
| `suricata/` | Luật IPS, IDS và threshold |
| `wazuh/` | Luật Wazuh và script gửi Telegram |
| `health/` | Health Monitoring: script và luật giám sát hệ thống (chức năng bổ trợ) |
| `slips/` | Cách chạy Slips trên máy IDS |
| `attack/` | Script chạy kịch bản kiểm thử (chỉ dùng trong lab cô lập) |
| `network/` | Cấu hình mạng |
| `tests/` | Unit test cho script gửi Telegram, script kiểm tra và kết quả chạy |
| `docs/` | Đặc tả SRS/SDD và sơ đồ thiết kế |
| `evidence/` | Minh chứng kết quả |
| `.github/workflows/` | CI: kiểm tra cú pháp và chạy unit test |

## Cài đặt
- Luật Suricata: chép vào `/etc/suricata/rules/custom.rules` trên máy tương ứng.
- `threshold.conf`: chép vào `/etc/suricata/` trên máy IDS. Tệp này trên máy IPS để trống.
- Luật Wazuh: chép vào `/var/ossec/etc/rules/`.
- Telegram: chép `custom-telegram.py` vào `/var/ossec/integrations/`, điền `BOT_TOKEN` và `CHAT_ID` ngay trong tệp
  trên máy Wazuh, quyền `750`, chủ sở hữu `root:wazuh`. Không đưa bản đã điền token lên Git.
- Health Monitoring: xem `health/README.md`.

## Lịch sử
Trước khi có repo này, nhóm cấu hình trực tiếp trên các máy ảo của lab.
