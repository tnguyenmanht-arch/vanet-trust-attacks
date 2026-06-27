# VANET Trust Management — Mô phỏng tấn công Sybil & DoS

Mô phỏng VANET (Vehicular Ad-hoc Network) bằng **SUMO + TraCI**, minh họa
cách một **Trust Management Engine** đánh giá độ tin cậy của message V2V
theo thời gian thực và phát hiện 2 dạng tấn công phổ biến: **Sybil**
(giả mạo nhiều danh tính) và **DoS** (làm nghẽn mạng bằng spam message).

Cả 2 project dùng chung một framework trust theo công thức EWMA:

```
T_new = α · T_old + (1 - α) · Score_message
```

nhưng `Score_message` được tính từ các thành phần khác nhau, tùy đặc trưng
của từng loại tấn công (xem chi tiết ở mỗi mục dưới).

## Cấu trúc

```
vanet_trust/
├── sybil_attack/     # Mô phỏng tấn công Sybil
└── dos_attack/       # Mô phỏng tấn công DoS (beacon flooding)
```

Hai project **hoàn toàn độc lập** — mỗi project có map, route, trust engine,
TraCI controller và visualizer riêng, không chia sẻ file nào.

## Yêu cầu môi trường

- [SUMO](https://sumo.dlr.de/) đã cài, `SUMO_HOME=/usr/share/sumo` (gồm `netconvert`, `sumo-gui`)
- Python 3 virtualenv có `traci`, `matplotlib`, `numpy`, `pandas` (ví dụ tại `~/vanet_env`)

## Chạy mô phỏng

```bash
cd sybil_attack && ./run.sh
# hoặc
cd dos_attack && ./run.sh
```

Mỗi `run.sh` sẽ tự động: kích hoạt virtualenv → generate `map.net.xml` bằng
`netconvert` → mở SUMO-GUI và chạy TraCI controller (`simulation.py`, có log
real-time ra terminal) → ghi `results.csv` → tự vẽ chart (`visualizer.py`).

---

## 1. Sybil Attack (`sybil_attack/`)

**Kịch bản:** xe A di chuyển bình thường trên đường thẳng 1km, nhận message
V2V từ xe B. Đến giây t=10, xe B (kẻ tấn công) "phân thân" thành 4 ID giả
**B1, B2, B3, B4**, tất cả cùng phát một tin giả ("Tai nan phia truoc tai vi
tri 500m") từ vị trí gần như trùng nhau tại cùng thời điểm.

**Score_message** = `0.10·Freshness + 0.15·Plausibility + 0.20·Rate + 0.15·Consistency + 0.40·Identity_uniqueness`

- `Identity_uniqueness` (trọng số cao nhất) đo độ "trùng lặp": nhiều ID báo
  cáo vị trí gần nhau tại cùng thời điểm → giảm mạnh, đây là dấu hiệu đặc
  trưng nhất của Sybil.
- Một ID chỉ bị **khẳng định** là Sybil khi dấu hiệu trùng lặp (vị trí + nội
  dung + thời điểm với ≥2 ID khác) lặp lại liên tục trong **6 bước** (tránh
  báo động giả từ 1 lần trùng ngẫu nhiên).

**Kết quả:** tấn công bắt đầu t=10s → trust rơi vào vùng nghi ngờ ngay →
**Sybil được khẳng định chính xác tại t=15s**, các ID giả chuyển màu đỏ trên
SUMO-GUI (kèm đường liên kết V2V và log real-time ra terminal).

## 2. DoS Attack (`dos_attack/`)

**Kịch bản:** xe B tăng tốc độ gửi beacon theo 2 tầng: bình thường 1 msg/s
(t<10s) → tầng 1: 20 msg/s (t=10–20s) → tầng 2: 50 msg/s (t≥20s), làm xe A
quá tải xử lý.

**Score_message** = `0.05·Freshness + 0.10·Plausibility + 0.75·Rate + 0.10·Consistency`

- Không có `Identity_uniqueness` vì DoS chỉ có 1 ID duy nhất, không liên
  quan đa danh tính.
- `Freshness` được định nghĩa **ngược lại** so với Sybil: điểm cao nhất khi
  khoảng cách giữa các message gần nhịp beacon chuẩn (~1s) — gửi quá nhanh
  (flood) bị trừ điểm, tránh việc chính hành vi spam lại được chấm điểm cao.
- `Rate` chiếm trọng số áp đảo (0.75) vì DoS bản chất là vi phạm về tần suất.
- Đánh giá **1 lần EWMA/giây** (tổng hợp toàn bộ message trong giây đó),
  không đánh giá riêng từng message — vì cập nhật EWMA 20-50 lần/giây sẽ
  làm trust crash gần như ngay lập tức, không thể hiện được quá trình suy
  giảm tin cậy theo thời gian.

**Hai tầng phản ứng tách rời:**
- `is_suspicious` — dựa trực tiếp vào **Rate** (>5 msg/s liên tục 3 giây) →
  phản ứng nhanh, không cần chờ trust giảm.
- `is_blocked` — dựa vào **Trust < 0.3** → xe A **chặn hẳn**, không xử lý
  message từ ID đó nữa (dù vẫn tiếp tục bị flood).

**Kết quả:** rate-based flag xác nhận nghi vấn tại **t=12s** (nhanh hơn cả
lúc trust thực sự giảm dưới ngưỡng 0.5) → rate leo lên 50 msg/s tại t=20s →
trust < 0.3 → **xe A chặn hoàn toàn message từ xe B tại t=24s**.

---

## Output mỗi lần chạy

- `results.csv` — log chi tiết từng giây/message (trust, breakdown điểm số, cờ phát hiện)
- `*_charts.png` — biểu đồ trust score / rate theo thời gian, highlight thời điểm phát hiện
- Log real-time ra terminal (chạy `run.sh` từ terminal riêng để xem song song với SUMO-GUI)
