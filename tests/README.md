# Unit test

`test_custom_telegram.py` có 21 ca kiểm thử cho `wazuh/custom-telegram.py`: lọc theo Level, chống gửi trùng 300 giây,
gửi lại khi API lỗi, phân loại mức độ, nội dung cảnh báo Security, Defender và Health.

Telegram API được giả lập nên không gửi tin thật và không cần token.

Chạy trên Linux, từ thư mục gốc của kho:

```bash
pip install pytest
python3 -m pytest tests -v
```

## Script kiểm tra

`chay_kiem_tra.sh` chạy lần lượt: phân tích tĩnh, 21 ca unit test kèm độ phủ, và phát lại 14 tệp pcap qua luật Suricata.
Chạy trên máy Ubuntu riêng có Internet và quyền sudo, không chạy trên máy IDS/IPS của lab:

```bash
bash chay_kiem_tra.sh "Họ tên người chạy"
```

Script tự cài công cụ, tải kho về và ghi kết quả vào thư mục `ket_qua_kiem_tra_<ngày giờ>`.

`ket_qua.txt` là kết quả nhóm chạy ngày 26/12/2026 ở commit `21a69bd`: unit test đạt 21/21, pcap đạt 14/14.

Unit test cũng tự chạy trên GitHub Actions mỗi khi có commit lên nhánh `main` (`.github/workflows/ci.yml`).
