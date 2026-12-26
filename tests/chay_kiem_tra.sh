#!/usr/bin/env bash
# Nhóm MiniSOC tự chạy lại: phân tích tĩnh, unit test, phát lại pcap.
# Chạy trên Ubuntu 24.04 trở lên, có Internet (máy ảo riêng hoặc WSL), không chạy trên máy IDS/IPS của lab.
# Cách chạy: bash chay_kiem_tra.sh "Họ tên người chạy"
set -uo pipefail

NGUOI_CHAY="${1:-}"
if [[ -z "${NGUOI_CHAY}" ]]; then
  echo 'Thiếu tên người chạy. Ví dụ: bash chay_kiem_tra.sh "Nguyen Huy Hoang"'
  exit 1
fi

REPO_URL="https://github.com/loinguyen1028/MiniSOC-IDS-IPS"
OUT="${PWD}/ket_qua_kiem_tra_$(date +%Y%m%d_%H%M%S)"
mkdir -p "${OUT}/pcap"
LOG="${OUT}/ket_qua.txt"
exec > >(tee -a "${LOG}") 2>&1

muc() { printf '\n===== %s =====\n' "$1"; }

muc "0. Cài công cụ"
if [[ "${BO_QUA_CAI_DAT:-0}" != "1" ]]; then
  sudo apt-get update -qq
  sudo apt-get install -y -qq git python3-venv shellcheck libxml2-utils suricata >/dev/null
fi
python3 -m venv "${OUT}/venv"
# shellcheck disable=SC1091
source "${OUT}/venv/bin/activate"
pip install -q pytest pytest-cov ruff==0.16.9 flake8 bandit==1.9.4 detect-secrets
git clone -q "${REPO_URL}" "${OUT}/repo" || exit 1
cd "${OUT}/repo" || exit 1

muc "1. Thông tin lần chạy"
echo "Người chạy : ${NGUOI_CHAY}"
echo "Thời gian  : $(date '+%d/%m/%Y %H:%M:%S %Z')"
echo "Máy        : $(whoami)@$(hostname)"
echo "Commit     : $(git log -1 --format='%h %ad' --date=iso), $(git rev-list --count HEAD) commit"
suricata -V
shellcheck --version | sed -n 2p
ruff --version
bandit --version | head -1

muc "2. Phân tích tĩnh"
echo "--- bash -n";                bash -n attack/auto_attack.sh && echo "Hợp lệ"
echo "--- ShellCheck -o all";      shellcheck -o all attack/auto_attack.sh && echo "0 ghi chú"
echo "--- Ruff";                   ruff check --no-cache --output-format concise wazuh/custom-telegram.py
echo "--- Flake8";                 flake8 wazuh/custom-telegram.py && echo "0 lỗi"
echo "--- Bandit";                 bandit -q wazuh/custom-telegram.py 2>/dev/null | grep -E '^>> Issue|Severity: '
echo "--- xmllint";                xmllint --noout wazuh/local_rules.xml health/*.xml && echo "Hợp lệ, $(grep -c '<rule id=' wazuh/local_rules.xml) luật trong local_rules.xml"
echo "--- detect-secrets";         detect-secrets scan --all-files | python3 -c 'import json,sys; print("Phát hiện:", json.load(sys.stdin)["results"] or "không có")'
for m in ips ids; do
  echo "--- suricata -T (${m})"
  mkdir -p "${OUT}/log_T_${m}"
  suricata -T -c /etc/suricata/suricata.yaml -S "suricata/${m}/custom.rules" -l "${OUT}/log_T_${m}" >/dev/null 2>&1 \
    && echo "Nạp được, $(grep -cE '^(alert|drop|pass) ' "suricata/${m}/custom.rules") luật" || echo "KHÔNG nạp được"
done

muc "3. Unit test"
python -m pytest tests -v --cov=wazuh --cov-report=term
echo "--- Độ phủ tính cả nhánh"
python -m pytest tests -q --cov=wazuh --cov-branch --cov-report=term | grep -E 'custom-telegram|passed|failed'

muc "4. Phát lại pcap"
cat > "${OUT}/tao_pcap.py" <<'PY'
"""Tạo pcap mẫu bằng thư viện chuẩn. Chỉ chứa mẫu chữ để khớp luật, không có mã khai thác."""
import struct
import sys

SRC, DST = "10.0.0.10", "192.168.10.10"
T0 = 1766700000.0


def ip(s):
    return bytes(int(x) for x in s.split("."))


def tong(d):
    if len(d) % 2:
        d += b"\0"
    s = sum(struct.unpack("!%dH" % (len(d) // 2), d))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF


def goi(a, b, sp, dp, seq, ack, co, data=b""):
    t = struct.pack("!HHIIBBHHH", sp, dp, seq, ack, 80, co, 64240, 0, 0)
    gia = ip(a) + ip(b) + struct.pack("!BBH", 0, 6, len(t) + len(data))
    c = tong(gia + t + data)
    t = t[:16] + struct.pack("!H", c) + t[18:]
    h = struct.pack("!BBHHHBBH", 69, 0, 40 + len(data), 1, 0, 64, 6, 0) + ip(a) + ip(b)
    h = h[:10] + struct.pack("!H", tong(h)) + h[12:]
    return b"\x02\0\0\0\0\2\x02\0\0\0\0\1\x08\0" + h + t + data


def ghi(ten, ds):
    with open(f"{sys.argv[1]}/{ten}.pcap", "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for t, g in ds:
            f.write(struct.pack("<IIII", int(t), int(t % 1 * 1e6), len(g), len(g)) + g)


def http(ten, yc, cong=80):
    tl = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK"
    s, d, n = 1000, 5000, len(yc)
    ds = [goi(SRC, DST, 40000, cong, s, 0, 2), goi(DST, SRC, cong, 40000, d, s + 1, 18),
          goi(SRC, DST, 40000, cong, s + 1, d + 1, 16), goi(SRC, DST, 40000, cong, s + 1, d + 1, 24, yc),
          goi(DST, SRC, cong, 40000, d + 1, s + 1 + n, 24, tl),
          goi(SRC, DST, 40000, cong, s + 1 + n, d + 1 + len(tl), 17),
          goi(DST, SRC, cong, 40000, d + 1 + len(tl), s + 2 + n, 17)]
    ghi(ten, [(T0 + i * 0.01, g) for i, g in enumerate(ds)])


def get(duong):
    return f"GET {duong} HTTP/1.1\r\nHost: {DST}\r\nUser-Agent: test\r\n\r\n".encode()


def post(duong, truong):
    b = f'--X\r\nContent-Disposition: form-data; name="{truong}"\r\n\r\nabc\r\n--X--\r\n'
    return (f"POST {duong} HTTP/1.1\r\nHost: {DST}\r\nContent-Type: multipart/form-data; boundary=X\r\n"
            f"Content-Length: {len(b)}\r\n\r\n{b}").encode()


def syn(ten, cong, giay):
    b = giay / len(cong)
    ghi(ten, [(T0 + i * b, goi(SRC, DST, 20000 + i, c, 1, 0, 2)) for i, c in enumerate(cong)])


http("01_sqli_schema", get("/dvwa/?id=1%20UNION%20SELECT%20table_name%20FROM%20information_schema.columns"))
http("02_sqli_cast", get("/dvwa/?id=1%20AND%20(SELECT%20CAST(1%20AS%20CHAR))"))
http("03_web_hop_le", get("/dvwa/?id=1&Submit=Submit"))
http("04a_grafana_get", get("/public/plugins/x/../../../test.txt"), 3001)
http("04b_grafana_post", post("/public/plugins/x/../../../test.txt", "a"), 3001)
http("05_grafana_hop_le", get("/public/plugins/x/img/logo.svg"), 3001)
http("06a_form_hop_le", post("/index.php", "ghi_chu"), 18110)
http("06b_form_files_R", post("/index.php", "files[R]"), 18110)
syn("07a_syn_99", [80] * 99, 4)
syn("07b_syn_200", [80] * 200, 4)
QUET = list(range(1, 101)) + [3000, 3001, 18110]
syn("08_quet_103_cong", QUET, 2)
http("10a_union_select", get("/dvwa/?id=1%20UNION%20SELECT%201,2"))
http("10b_xss_onerror", get("/dvwa/?name=%3Cimg%20src=x%20onerror=alert(1)%3E"))
PY
python3 "${OUT}/tao_pcap.py" "${OUT}/pcap"

DAT=0; SAI=0
# thu <mô tả> <ips|ids> <pcap> <SID cần xét, hoặc - nếu không luật nào được khớp> <số cảnh báo mong đợi, hoặc ">0">
thu() {
  local mota="$1" may="$2" pc="$3" sid="$4" mong="$5" d dem kq
  d="${OUT}/phat_lai/${may}_${pc}"; mkdir -p "${d}"
  suricata -c /etc/suricata/suricata.yaml -S "suricata/${may}/custom.rules" -r "${OUT}/pcap/${pc}.pcap" -l "${d}" -k none \
    --set vars.address-groups.HOME_NET="[192.168.0.0/16]" >"${d}/man_hinh.txt" 2>&1 || { echo "LỖI Suricata: ${mota}"; SAI=$((SAI+1)); return; }
  if [[ "${sid}" == "-" ]]; then dem=$(grep -c '\[1:' "${d}/fast.log"); else dem=$(grep -c "\[1:${sid}:" "${d}/fast.log"); fi
  if { [[ "${mong}" == ">0" ]] && (( dem > 0 )); } || [[ "${mong}" == "${dem}" ]]; then kq="ĐẠT"; DAT=$((DAT+1)); else kq="KHÔNG ĐẠT"; SAI=$((SAI+1)); fi
  printf '%-10s %-52s SID %-8s: %s cảnh báo (mong đợi %s)\n' "${kq}" "${mota}" "${sid}" "${dem}" "${mong}"
}
thu "TC-RUL-01 SELECT information_schema"          ips 01_sqli_schema    2017337 ">0"
thu "TC-RUL-02 SELECT CAST"                        ips 02_sqli_cast      2053467 ">0"
thu "TC-RUL-03 Yeu cau web binh thuong"            ips 03_web_hop_le     -       0
thu "TC-RUL-04 Grafana path traversal, GET"        ips 04a_grafana_get   1000007 ">0"
thu "TC-RUL-04 Grafana path traversal, POST"       ips 04b_grafana_post  1000007 ">0"
thu "TC-RUL-05 Tep tinh Grafana hop le"            ips 05_grafana_hop_le -       0
thu "TC-RUL-06 Bieu mau multipart hop le"          ips 06a_form_hop_le   -       0
thu "TC-RUL-06 Bieu mau co chuoi files[R"          ips 06b_form_files_R  1000006 ">0"
thu "TC-RUL-07 99 goi SYN trong 4 giay"            ips 07a_syn_99        1000005 0
thu "TC-RUL-07 200 goi SYN trong 4 giay"           ips 07b_syn_200       1000005 ">0"
thu "TC-RUL-08 Quet 103 cong"                      ips 08_quet_103_cong  1000005 0
thu "TC-RUL-09 Quet 103 cong tren IDS"             ids 08_quet_103_cong  1000003 1
thu "Gioi han: UNION SELECT khong khop"            ips 10a_union_select  -       0
thu "Gioi han: XSS onerror khong khop"             ips 10b_xss_onerror   -       0

muc "KẾT THÚC"
echo "Phát lại pcap: ${DAT} đạt, ${SAI} không đạt"
echo "Người chạy ${NGUOI_CHAY}, xong lúc $(date '+%d/%m/%Y %H:%M:%S')"
echo "Kết quả lưu tại: ${LOG}"
