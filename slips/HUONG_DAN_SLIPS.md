# Slips trên máy IDS

Slips (Stratosphere Linux IPS) đọc lưu lượng SPAN trên `ens33`.

```bash
sudo ip link set ens33 up promisc on
cd /home/hoang/StratosphereLinuxIPS
sudo ./venv/bin/python3 slips.py -i ens33 -w
```

- Lệnh trên dùng để chạy thủ công khi kiểm tra. Bình thường Slips chạy bằng dịch vụ `slips.service`, khởi động cùng máy:
  `systemctl status slips`.
- Không dùng tùy chọn `-p` (chặn và ARP poisoning).
- Giao diện web: `http://localhost:55000`, chỉ mở được trên máy IDS. Kết quả nằm trong thư mục `output/`.
- Xem tab Evidence; Alert chỉ xuất hiện khi điểm cộng dồn vượt ngưỡng.
