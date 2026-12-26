# Minh chứng thực nghiệm

Ảnh chụp từ hệ thống lab của nhóm, đã kiểm tra không chứa token, Chat ID hay cookie. Phân tích chi tiết nằm ở Chương 4
của báo cáo. Bài kiểm thử chỉ chạy trong lab, đích cố định là Web-Server `192.168.10.10` và hai máy Windows.

## Kết quả chín kịch bản (24/12/2026)

| # | Kịch bản | Suricata SID | Rule Wazuh | Xử lý | Nhật ký | Telegram |
|---|---|---|---|---|---|---|
| 1 | Quét cổng Nmap | IDS 2009358, 2001219, 1000003 | 100003; 100002, 100001 (Level 5) | Cảnh báo | [Suricata](01_nmap_suricata.png) | [ảnh](01_nmap_telegram.png) |
| 2 | SQL Injection | IPS 2016935 | 100006; 31103 (log Apache) | DROP | [Suricata](02_sqli_suricata.png) | [ảnh](02_sqli_telegram.png) |
| 3 | Reflected XSS | IPS 2009714 | 100009 | DROP | [Suricata](03_xss_suricata.png) | [ảnh](03_xss_telegram.png) |
| 4 | SSH Brute Force | IDS 2001219; IPS 2006546 | 100010 | DROP | [Suricata](04_ssh_suricata.png) | [ảnh](04_ssh_telegram.png) |
| 5 | SYN Flood | IDS 1000004; IPS 1000005 | 100005 | DROP | [Suricata](05_synflood_suricata.png) | [ảnh](05_synflood_telegram.png) |
| 6 | React2Shell (CVE-2025-55182) | IPS 2066027, 2066197 | 100011; 100012 (Level 5) | DROP | [Suricata](06_react2shell_suricata.png) | [ảnh](06_react2shell_telegram.png) |
| 7 | Grafana Path Traversal (CVE-2021-43798) | IPS 1000007 | 100014 | DROP | [Suricata](07_grafana_suricata.png) | [ảnh](07_grafana_telegram.png) |
| 8 | PHP2Shell (CVE-2026-109618) | IPS 1000006 | 100013 | DROP | [Suricata](08_php2shell_suricata.png) | [ảnh](08_php2shell_telegram.png) |
| 9 | EICAR trên hai máy Windows | Không áp dụng | 62123 | Defender phát hiện | [Defender](09_eicar_defender.png) | [ảnh](09_eicar_telegram.png) |

- 9/9 kịch bản có cảnh báo, 7/7 kịch bản có luật chặn đều có bản ghi `[Drop]`.
- DROP xác nhận gói khớp luật bị chặn, chưa chứng minh toàn bộ cuộc tấn công đã bị ngăn chặn.
- Các kịch bản 1–8 chạy từ [menu của `auto_attack.sh`](00_menu_auto_attack.png).

### Tổng hợp trên Wazuh

![Dashboard Wazuh](10_wazuh_dashboard.png)

![Danh sách 18 cảnh báo](10_wazuh_danh_sach_canh_bao.png)

## Health Monitoring (07/12/2026)

| Nhóm | Minh chứng |
|---|---|
| Dịch vụ Suricata | [Telegram](health_suricata_telegram.png), [Wazuh](health_suricata_wazuh.png), [nhật ký trạng thái](health_suricata_nhat_ky.png) |
| Wazuh Manager | [Telegram](health_manager_telegram.png), [timer giám sát độc lập](health_manager_timer.png) |
| Wazuh Agent | [Telegram](health_agent_telegram.png), [Wazuh](health_agent_wazuh.png) |
| Dung lượng phân vùng | [Telegram, mức 80–89%](health_disk_telegram.png), [Logtest, dữ liệu mô phỏng](health_disk_logtest.png) |
| Thời điểm cập nhật log | [Logtest, dữ liệu mô phỏng](health_log_logtest.png), [timer trên IDS và IPS](health_timer_log.png) |

Ảnh Agent mất kết nối chụp trước khi đánh số lại luật nên hiển thị Rule 100014; luật này nay là 100024.

## Slips (23–25/12/2026)

Ba lần quét cổng từ Kali ngày 25/12/2026 đều được ghi đúng nguồn, đúng loại `VERTICAL_PORT_SCAN`. Ảnh là lần quét thứ ba.
Dịch vụ: [trạng thái `slips.service` ngày 23/12](slips_service.png).

![Slips ghi nhận quét cổng](slips_quet_cong.png)

## Kiểm tra khác (07/12/2026)

- [Kết nối từ Kali đến bốn máy đích](11_ping.png): 20/20 gói có phản hồi.
- [Sáu Wazuh Agent ở trạng thái Active](11_wazuh_agent.png).
- [Sự kiện EICAR trên Wazuh ở lần thử đầu](11_eicar_wazuh_0712.png).
