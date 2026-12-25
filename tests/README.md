# Unit test

`test_custom_telegram.py` có 21 ca kiểm thử cho `wazuh/custom-telegram.py`: lọc theo Level, chống gửi trùng 300 giây,
gửi lại khi API lỗi, phân loại mức độ, nội dung cảnh báo Security, Defender và Health.

Telegram API được giả lập nên không gửi tin thật và không cần token.

Chạy trên Linux, từ thư mục gốc của kho:

```bash
pip install pytest
python3 -m pytest tests -v
```
