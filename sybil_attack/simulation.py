# -*- coding: utf-8 -*-
"""
simulation.py
--------------
TraCI controller cho kịch bản tấn công Sybil trong VANET.

Kịch bản:
  - t = 0..10s : xe A và xe B di chuyển bình thường, xe B phát beacon hợp lệ
                 (nội dung trung thực, vị trí thật của B).
  - t = 10s    : xe B (thật) bắt đầu tấn công Sybil - "phân thân" thành 4 ID
                 giả B1, B2, B3, B4. Cả 4 ID đều phát CÙNG một tin giả
                 ("Tai nan phia truoc tai vi tri 500m") từ vị trí gần như
                 trùng nhau (xấp xỉ vị trí thật của B) tại cùng thời điểm.
  - ~t = 15s   : trust engine chạy trên xe A tích lũy đủ bằng chứng quan sát
                 LIÊN TỤC (vị trí + nội dung + thời điểm trùng nhau giữa
                 nhiều ID) và CHÍNH THỨC khẳng định đây là Sybil attack,
                 hạ trust và đổi màu các ID giả sang đỏ.

Mỗi message được trust_engine.py đánh giá và ghi log ra results.csv để
visualizer.py vẽ biểu đồ sau khi mô phỏng kết thúc.
"""

import os
import sys
import csv
import time
import random

# ---------------------------------------------------------------------------
# Cấu hình môi trường SUMO / TraCI
# ---------------------------------------------------------------------------
if "SUMO_HOME" not in os.environ:
    os.environ["SUMO_HOME"] = "/usr/share/sumo"
sys.path.append(os.path.join(os.environ["SUMO_HOME"], "tools"))

import traci  # noqa: E402
from sumolib import checkBinary  # noqa: E402

from trust_engine import TrustEngine  # noqa: E402

# Seed cố định để toàn bộ kịch bản (vị trí jitter của các ID giả) lặp lại được
random.seed(42)

# ---------------------------------------------------------------------------
# Hằng số kịch bản
# ---------------------------------------------------------------------------
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
SUMOCFG = os.path.join(BASE_DIR, "map", "simulation.sumocfg")
RESULTS_CSV = os.path.join(BASE_DIR, "results.csv")

ATTACK_START_TIME = 10.0   # thời điểm xe B bắt đầu tấn công Sybil
SIM_END_TIME = 40.0        # tổng thời gian mô phỏng (giây)
COMM_RANGE = 300.0         # phạm vi nhận message V2V của xe A (mét)
STEP_DELAY = 0.5           # giây thực (wall-clock) nghỉ giữa mỗi bước mô phỏng,
                           # giúp quan sát rõ trên SUMO-GUI (không có dòng này
                           # GUI bị TraCI điều khiển sẽ chạy hết tốc lực, không
                           # bị giới hạn bởi thanh "Delay" trên giao diện)

SYBIL_IDS = ["B1", "B2", "B3", "B4"]
FAKE_CONTENT = "Tai nan phia truoc tai vi tri 500m"
NORMAL_CONTENT = "Xe dang di binh thuong, toc do on dinh"
JITTER_X = 2.0              # độ lệch vị trí giả lập theo phương dọc đường (m)
JITTER_Y = 1.0              # độ lệch vị trí giả lập theo phương ngang đường (m)


def _dist(p1, p2):
    return ((p1[0] - p2[0]) ** 2 + (p1[1] - p2[1]) ** 2) ** 0.5


def spawn_sybil_ghosts(base_pos):
    """Cho xe B (thật) 'phân thân' thành 4 ID giả bằng cách thêm 4 xe SUMO mới
    đứng gần vị trí hiện tại của B, chỉ nhằm minh họa trực quan trên GUI.
    Logic trust/Sybil KHÔNG phụ thuộc vào việc các xe ma này có được đặt đúng
    vị trí ngay lập tức hay không (SUMO cần ~1 bước để "ổn định" xe mới add)."""
    bx, by = base_pos
    for i, vid in enumerate(SYBIL_IDS, start=1):
        traci.vehicle.add(vid, routeID="route0", typeID="sybil", depart="now")
        try:
            traci.vehicle.moveToXY(vid, edgeID="E0", laneIndex=0,
                                    x=bx + 0.5 * i, y=by, keepRoute=2)
        except traci.exceptions.TraCIException:
            pass


def update_ghost_visual(vid, pos):
    """Di chuyển ID giả tới đúng vị trí được khai báo trong message - chỉ để
    hiển thị trực quan trên SUMO-GUI, không ảnh hưởng tới trust engine."""
    if vid not in traci.vehicle.getIDList():
        return
    try:
        traci.vehicle.moveToXY(vid, edgeID="E0", laneIndex=0,
                                x=pos[0], y=pos[1], keepRoute=2)
    except traci.exceptions.TraCIException:
        pass


def set_color_safe(vid, color):
    if vid in traci.vehicle.getIDList():
        traci.vehicle.setColor(vid, color)


def update_link(link_id, pos_a, pos_msg, color):
    """Vẽ (hoặc cập nhật) một đường thẳng trên SUMO-GUI nối xe A tới vị trí
    người gửi message - mô phỏng trực quan 'đường truyền V2V' để người xem
    thấy rõ ai đang gửi tin cho ai, không chỉ là màu xe đổi mà không rõ lý do."""
    shape = [pos_a, pos_msg]
    if link_id in traci.polygon.getIDList():
        traci.polygon.setShape(link_id, shape)
        traci.polygon.setColor(link_id, color)
    else:
        traci.polygon.add(link_id, shape, color, fill=False, lineWidth=0.6)


def remove_link(link_id):
    if link_id in traci.polygon.getIDList():
        traci.polygon.remove(link_id)


def trust_zone_label(trust_value, is_sybil):
    """Trả về nhãn vùng trust dạng chữ, dùng cho log terminal (khớp với màu
    hiển thị trên GUI do TrustEngine.get_color_for_trust quy định)."""
    if is_sybil:
        return "DO (SYBIL DETECTED)"
    if trust_value < 0.4:
        return "DO"
    if trust_value < 0.7:
        return "VANG"
    return "XANH"


def write_csv(rows):
    if not rows:
        return
    with open(RESULTS_CSV, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)


def main():
    sumo_binary = checkBinary("sumo-gui")
    traci.start([sumo_binary, "-c", SUMOCFG, "--start"])

    engine = TrustEngine()
    log_rows = []
    attack_started = False
    sybil_announced = False

    print("=== BAT DAU MO PHONG TAN CONG SYBIL TRONG VANET ===", flush=True)

    try:
        while True:
            traci.simulationStep()
            time.sleep(STEP_DELAY)  # cho phép quan sát rõ trên SUMO-GUI
            t = traci.simulation.getTime()
            if t > SIM_END_TIME:
                break

            vehicle_ids = traci.vehicle.getIDList()
            if "A" not in vehicle_ids or "B" not in vehicle_ids:
                continue

            a_pos = traci.vehicle.getPosition("A")
            b_pos = traci.vehicle.getPosition("B")

            messages = []

            if t < ATTACK_START_TIME:
                # --- Giai đoạn bình thường: B phát beacon hợp lệ ---
                messages.append({
                    "id": "B", "content": NORMAL_CONTENT,
                    "pos": b_pos, "timestamp": t,
                })
            else:
                # --- Giai đoạn tấn công Sybil ---
                if not attack_started:
                    print(f"[t={t:.0f}s] Xe B bat dau tan cong Sybil: phan than "
                          f"thanh 4 ID gia {SYBIL_IDS}, cung phat tin gia tu "
                          f"vi tri xap xi nhau.", flush=True)
                    spawn_sybil_ghosts(b_pos)
                    remove_link("link_B")  # B không còn tự phát beacon dưới danh tính thực nữa
                    attack_started = True

                for i, vid in enumerate(SYBIL_IDS, start=1):
                    fake_pos = (
                        b_pos[0] + random.uniform(-JITTER_X, JITTER_X),
                        b_pos[1] + random.uniform(-JITTER_Y, JITTER_Y),
                    )
                    messages.append({
                        "id": vid, "content": FAKE_CONTENT,
                        "pos": fake_pos, "timestamp": t,
                    })

            # --- Xe A chỉ xử lý các message trong phạm vi truyền tin (COMM_RANGE) ---
            received = [m for m in messages if _dist(a_pos, m["pos"]) <= COMM_RANGE]

            any_sybil_this_step = False
            for msg in received:
                trust_new, score_msg, is_sybil, breakdown = engine.evaluate_message(msg, received)
                color = engine.get_color_for_trust(trust_new, is_sybil)

                if msg["id"] != "B":
                    update_ghost_visual(msg["id"], msg["pos"])
                set_color_safe(msg["id"], color)

                # --- Vẽ đường liên kết V2V (A <-> người gửi) trên GUI, đổi màu theo trust ---
                update_link(f"link_{msg['id']}", a_pos, msg["pos"], color)

                # --- Log real-time ra terminal để người xem hiểu rõ message vừa được gửi/đánh giá ---
                print(f"  [t={t:5.1f}s] V2V: A <- {msg['id']:<3} | \"{msg['content']}\" "
                      f"| pos=({msg['pos'][0]:6.1f},{msg['pos'][1]:5.1f}) "
                      f"| trust={trust_new:.3f} (uniq={breakdown['identity_uniqueness']:.2f}) "
                      f"| {trust_zone_label(trust_new, is_sybil)}", flush=True)

                if is_sybil:
                    any_sybil_this_step = True
                    if not sybil_announced:
                        print(f"[t={t:.0f}s] !!! PHAT HIEN SYBIL ATTACK !!! "
                              f"Cac ID {SYBIL_IDS} bao cao vi tri/noi dung/thoi diem "
                              f"trung nhau lien tuc -> trust giam, danh dau mau do.", flush=True)
                        sybil_announced = True

                log_rows.append({
                    "time": t,
                    "id": msg["id"],
                    "trust": round(trust_new, 4),
                    "score_message": round(score_msg, 4),
                    "freshness": round(breakdown["freshness"], 4),
                    "plausibility": round(breakdown["plausibility"], 4),
                    "rate": round(breakdown["rate"], 4),
                    "consistency": round(breakdown["consistency"], 4),
                    "identity_uniqueness": round(breakdown["identity_uniqueness"], 4),
                    "is_sybil": is_sybil,
                    "pos_x": round(msg["pos"][0], 2),
                    "pos_y": round(msg["pos"][1], 2),
                })

            if any_sybil_this_step:
                set_color_safe("B", (255, 0, 0, 255))

    finally:
        traci.close()

    write_csv(log_rows)
    print(f"=== KET THUC MO PHONG. Da ghi {len(log_rows)} dong vao {RESULTS_CSV} ===", flush=True)


if __name__ == "__main__":
    main()
