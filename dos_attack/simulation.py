# -*- coding: utf-8 -*-
"""
simulation.py
--------------
TraCI controller cho kịch bản tấn công DoS (beacon flooding) trong VANET.

Kịch bản:
  - t = 0..10s  : xe A và xe B di chuyển bình thường, B phát 1 beacon/giây.
  - t = 10..20s : xe B tăng tốc độ gửi lên 20 message/giây (tầng 1).
  - t = 20..35s : xe B tiếp tục leo thang lên 50 message/giây (tầng 2).

Hai cơ chế phản ứng tách rời (xem trust_engine.py):
  - is_suspicious: phát hiện NHANH dựa trên tốc độ gửi vượt ngưỡng liên tục.
  - is_blocked   : khi trust < 0.3, xe A CHẶN HẲN, không xử lý message từ B
                   nữa (dù B vẫn tiếp tục flood).

LƯU Ý THIẾT KẾ: vì cần mô phỏng 20-50 message/giây trong khi SUMO chỉ bước
1 giây/step, việc "gửi & đánh giá message" được tách rời khỏi vật lý xe của
SUMO - mỗi bước mô phỏng, ta tổng hợp SỐ LƯỢNG message của giây đó và gọi
trust_engine.evaluate_second() đúng 1 lần (xem docstring trong trust_engine.py
để hiểu vì sao không đánh giá riêng từng message khi đang bị flood).

Mỗi giây được ghi log ra results.csv để visualizer.py vẽ biểu đồ.
"""

import os
import sys
import csv
import time

# ---------------------------------------------------------------------------
# Cấu hình môi trường SUMO / TraCI
# ---------------------------------------------------------------------------
if "SUMO_HOME" not in os.environ:
    os.environ["SUMO_HOME"] = "/usr/share/sumo"
sys.path.append(os.path.join(os.environ["SUMO_HOME"], "tools"))

import traci  # noqa: E402
from sumolib import checkBinary  # noqa: E402

from trust_engine import TrustEngine  # noqa: E402

# ---------------------------------------------------------------------------
# Hằng số kịch bản
# ---------------------------------------------------------------------------
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
SUMOCFG = os.path.join(BASE_DIR, "map", "simulation.sumocfg")
RESULTS_CSV = os.path.join(BASE_DIR, "results.csv")

ATTACK_TIER1_START = 10.0   # B tang len 20 msg/s
ATTACK_TIER2_START = 20.0   # B tang len 50 msg/s
SIM_END_TIME = 35.0
STEP_DELAY = 0.5             # giay thuc nghi giua moi buoc, de quan sat ro tren GUI

NORMAL_RATE = 1
TIER1_RATE = 20
TIER2_RATE = 50
NORMAL_CONTENT = "Xe dang di binh thuong, toc do on dinh"


def rate_for_time(t):
    if t < ATTACK_TIER1_START:
        return NORMAL_RATE
    if t < ATTACK_TIER2_START:
        return TIER1_RATE
    return TIER2_RATE


def set_color_safe(vid, color):
    if vid in traci.vehicle.getIDList():
        traci.vehicle.setColor(vid, color)


def update_link(link_id, pos_a, pos_b, color):
    """Vẽ/cập nhật đường liên kết V2V (A <-> B) trên SUMO-GUI, đổi màu theo trust."""
    shape = [pos_a, pos_b]
    if link_id in traci.polygon.getIDList():
        traci.polygon.setShape(link_id, shape)
        traci.polygon.setColor(link_id, color)
    else:
        traci.polygon.add(link_id, shape, color, fill=False, lineWidth=0.6)


def remove_link(link_id):
    if link_id in traci.polygon.getIDList():
        traci.polygon.remove(link_id)


def status_label(result):
    if result["is_blocked"]:
        return "BI CHAN"
    if result["trust"] < 0.3:
        return "DO (sap bi chan)"
    if result["trust"] < 0.5 or result["is_suspicious"]:
        return "VANG (nghi van DoS)"
    return "XANH (binh thuong)"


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
    suspicious_announced = False
    blocked_announced = False

    print("=== BAT DAU MO PHONG TAN CONG DoS (BEACON FLOODING) ===", flush=True)

    try:
        while True:
            traci.simulationStep()
            time.sleep(STEP_DELAY)
            t = traci.simulation.getTime()
            if t > SIM_END_TIME:
                break

            vehicle_ids = traci.vehicle.getIDList()
            if "A" not in vehicle_ids or "B" not in vehicle_ids:
                continue

            a_pos = traci.vehicle.getPosition("A")
            b_pos = traci.vehicle.getPosition("B")
            rate = rate_for_time(t)

            if engine.is_blocked("B"):
                # --- Xe A da CHAN, khong xu ly message tu B nua du B van flood ---
                print(f"[t={t:5.1f}s] (DA CHAN) B van gui ~{rate} msg/s nhung "
                      f"xe A khong xu ly nua. trust(B)={engine.get_trust('B'):.3f}",
                      flush=True)
                set_color_safe("B", engine.get_color_for_trust(engine.get_trust("B"), True))
                remove_link("link_B")
                log_rows.append({
                    "time": t, "rate": rate, "trust": round(engine.get_trust("B"), 4),
                    "score_message": "", "freshness": "", "plausibility": "",
                    "rate_score": "", "consistency": "",
                    "is_suspicious": True, "is_blocked": True, "status": "BLOCKED",
                })
                continue

            result = engine.evaluate_second("B", NORMAL_CONTENT, b_pos, rate, t)
            color = engine.get_color_for_trust(result["trust"], result["is_blocked"])
            set_color_safe("B", color)
            update_link("link_B", a_pos, b_pos, color)

            status = status_label(result)
            print(f"[t={t:5.1f}s] B gui {rate:2d} msg/s | trust={result['trust']:.3f} "
                  f"(rate_score={result['breakdown']['rate']:.2f}, "
                  f"freshness={result['breakdown']['freshness']:.2f}) | {status}",
                  flush=True)

            if result["is_suspicious"] and not suspicious_announced:
                print(f"[t={t:.0f}s] !!! NGHI VAN DoS: toc do gui > 5 msg/s lien tuc "
                      f"{engine.rate_confirm_seconds} giay !!!", flush=True)
                suspicious_announced = True

            if result["is_blocked"] and not blocked_announced:
                print(f"[t={t:.0f}s] !!! TRUST < 0.3 -> XE A CHAN HOAN TOAN "
                      f"MESSAGE TU XE B !!!", flush=True)
                blocked_announced = True

            log_rows.append({
                "time": t,
                "rate": rate,
                "trust": round(result["trust"], 4),
                "score_message": round(result["score_message"], 4),
                "freshness": round(result["breakdown"]["freshness"], 4),
                "plausibility": round(result["breakdown"]["plausibility"], 4),
                "rate_score": round(result["breakdown"]["rate"], 4),
                "consistency": round(result["breakdown"]["consistency"], 4),
                "is_suspicious": result["is_suspicious"],
                "is_blocked": result["is_blocked"],
                "status": status,
            })

    finally:
        traci.close()

    write_csv(log_rows)
    print(f"=== KET THUC MO PHONG. Da ghi {len(log_rows)} dong vao {RESULTS_CSV} ===", flush=True)


if __name__ == "__main__":
    main()
