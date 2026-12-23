# Slips trên máy IDS

Slips (Stratosphere Linux IPS) đọc lưu lượng SPAN trên `ens33`.

```bash
sudo ip link set ens33 up promisc on
sudo ./slips.py -i ens33 -w
```

- Không dùng tùy chọn `-p` (chặn và ARP poisoning).
- Giao diện web: cổng 55000. Kết quả nằm trong thư mục `output/`.
- Xem tab Evidence; Alert chỉ xuất hiện khi điểm cộng dồn vượt ngưỡng.
