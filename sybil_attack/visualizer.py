# -*- coding: utf-8 -*-
"""
visualizer.py
--------------
Vẽ biểu đồ trực quan hóa kết quả mô phỏng tấn công Sybil từ results.csv:
  1. Trust score của các ID giả B1, B2, B3, B4 theo thời gian.
  2. Identity_uniqueness score của các ID giả theo thời gian.
  3. Đánh dấu (highlight) thời điểm trust engine chính thức phát hiện Sybil.
"""

import os

import matplotlib.pyplot as plt
import numpy as np
import pandas as pd

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
RESULTS_CSV = os.path.join(BASE_DIR, "results.csv")
OUTPUT_PNG = os.path.join(BASE_DIR, "sybil_attack_charts.png")

SYBIL_IDS = ["B1", "B2", "B3", "B4"]
COLORS = {"B1": "tab:red", "B2": "tab:orange", "B3": "tab:purple", "B4": "tab:brown"}
LINESTYLES = {"B1": "-", "B2": "--", "B3": "-.", "B4": ":"}
MARKERS = {"B1": "o", "B2": "s", "B3": "^", "B4": "D"}

# 4 ID giả hành xử HOÀN TOÀN đối xứng (cùng công thức, jitter vị trí không ảnh
# hưởng điểm số) nên giá trị trust/identity_uniqueness của chúng trùng nhau
# tuyệt đối -> 4 đường vẽ chồng khít lên nhau, chỉ thấy đường vẽ sau cùng.
# Dịch nhẹ mỗi đường theo trục y (chỉ để HIỂN THỊ, không sửa dữ liệu thật) để
# người xem vẫn thấy được cả 4 đường riêng biệt.
DISPLAY_OFFSETS = {"B1": 0.012, "B2": 0.004, "B3": -0.004, "B4": -0.012}


def main():
    df = pd.read_csv(RESULTS_CSV)
    df_sybil = df[df["id"].isin(SYBIL_IDS)]

    # Thời điểm trust engine CHÍNH THỨC khẳng định Sybil (is_sybil chuyển True lần đầu)
    detected = df_sybil[df_sybil["is_sybil"]]
    detect_time = detected["time"].min() if not detected.empty else None

    fig, (ax1, ax2) = plt.subplots(2, 1, figsize=(10, 8), sharex=True)

    # --- Biểu đồ 1: Trust score theo thời gian ---
    for vid in SYBIL_IDS:
        sub = df_sybil[df_sybil["id"] == vid]
        ax1.plot(sub["time"], sub["trust"] + DISPLAY_OFFSETS[vid], label=vid,
                  color=COLORS[vid], linestyle=LINESTYLES[vid], marker=MARKERS[vid],
                  markersize=4, linewidth=1.5, alpha=0.85)

    ax1.axhline(0.7, color="green", linestyle="--", alpha=0.4, linewidth=1)
    ax1.axhline(0.4, color="orange", linestyle="--", alpha=0.4, linewidth=1)
    ax1.set_ylabel("Trust score")
    ax1.set_title("Trust score cua cac ID gia B1-B4 theo thoi gian")
    ax1.set_ylim(0, 1.05)
    ax1.legend(loc="upper right")
    ax1.grid(alpha=0.3)

    # --- Biểu đồ 2: Identity uniqueness theo thời gian ---
    for vid in SYBIL_IDS:
        sub = df_sybil[df_sybil["id"] == vid]
        ax2.plot(sub["time"], sub["identity_uniqueness"] + DISPLAY_OFFSETS[vid], label=vid,
                  color=COLORS[vid], linestyle=LINESTYLES[vid], marker=MARKERS[vid],
                  markersize=4, linewidth=1.5, alpha=0.85)

    ax2.set_xlabel("Thoi gian (s)")
    ax2.set_ylabel("Identity uniqueness")
    ax2.set_title("Identity uniqueness cua cac ID gia B1-B4 theo thoi gian")
    ax2.set_ylim(-0.1, 1.1)
    ax2.legend(loc="upper right")
    ax2.grid(alpha=0.3)

    fig.text(0.5, 0.01,
              "Luu y: 4 duong gan nhu trung gia tri (cuoc tan cong hoan toan doi xung) "
              "- da dich nhe +-0.012 theo truc y de de phan biet, KHONG phai du lieu thuc.",
              ha="center", fontsize=8, style="italic", color="dimgray")

    # --- Highlight thời điểm phát hiện Sybil trên cả 2 biểu đồ ---
    if detect_time is not None and not np.isnan(detect_time):
        for ax in (ax1, ax2):
            ax.axvline(detect_time, color="red", linestyle="-", linewidth=2, alpha=0.7)
            ax.text(detect_time + 0.3, ax.get_ylim()[1] * 0.9,
                    f"Sybil detected\nt={detect_time:.0f}s",
                    color="red", fontsize=9, fontweight="bold")

    fig.suptitle("Ket qua phat hien tan cong Sybil trong VANET", fontsize=13, fontweight="bold")
    fig.tight_layout(rect=(0, 0.03, 1, 1))
    fig.savefig(OUTPUT_PNG, dpi=150)
    print(f"Da luu bieu do vao: {OUTPUT_PNG}")

    plt.show()


if __name__ == "__main__":
    main()
