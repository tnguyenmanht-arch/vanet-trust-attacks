# -*- coding: utf-8 -*-
"""
visualizer.py
--------------
Vẽ biểu đồ trực quan hóa kết quả mô phỏng tấn công DoS từ results.csv:
  1. Tốc độ gửi message (message_rate) của xe B theo thời gian.
  2. Trust score của xe B theo thời gian, kèm 2 ngưỡng (nghi ngờ 0.5,
     chặn 0.3) và highlight thời điểm "nghi vấn DoS" + "bị chặn".
"""

import os

import matplotlib.pyplot as plt
import pandas as pd

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
RESULTS_CSV = os.path.join(BASE_DIR, "results.csv")
OUTPUT_PNG = os.path.join(BASE_DIR, "dos_attack_charts.png")


def main():
    df = pd.read_csv(RESULTS_CSV)

    suspicious_rows = df[df["is_suspicious"]]
    suspicious_time = suspicious_rows["time"].min() if not suspicious_rows.empty else None

    blocked_rows = df[df["is_blocked"]]
    blocked_time = blocked_rows["time"].min() if not blocked_rows.empty else None

    fig, (ax1, ax2) = plt.subplots(2, 1, figsize=(10, 8), sharex=True)

    # --- Biểu đồ 1: Toc do gui message (rate) theo thoi gian ---
    ax1.step(df["time"], df["rate"], where="post", color="tab:blue", linewidth=2)
    ax1.axhline(5, color="orange", linestyle="--", alpha=0.5, linewidth=1, label="Nguong binh thuong (5 msg/s)")
    ax1.set_ylabel("Message rate (msg/s)")
    ax1.set_title("Toc do gui message cua xe B theo thoi gian")
    ax1.legend(loc="upper left")
    ax1.grid(alpha=0.3)

    # --- Biểu đồ 2: Trust score theo thoi gian ---
    ax2.plot(df["time"], df["trust"], color="tab:red", marker="o", markersize=3, linewidth=1.8)
    ax2.axhline(0.5, color="gold", linestyle="--", alpha=0.6, linewidth=1, label="Nguong nghi ngo (0.5)")
    ax2.axhline(0.3, color="darkred", linestyle="--", alpha=0.6, linewidth=1, label="Nguong chan (0.3)")
    ax2.set_xlabel("Thoi gian (s)")
    ax2.set_ylabel("Trust score")
    ax2.set_title("Trust score cua xe B theo thoi gian")
    ax2.set_ylim(0, 1.05)
    ax2.legend(loc="upper right")
    ax2.grid(alpha=0.3)

    # --- Highlight thoi diem nghi van DoS va thoi diem bi chan ---
    for ax in (ax1, ax2):
        top = ax.get_ylim()[1]
        if suspicious_time is not None:
            ax.axvline(suspicious_time, color="orange", linestyle="-", linewidth=2, alpha=0.7)
            ax.text(suspicious_time + 0.3, top * 0.85, f"Nghi van DoS\nt={suspicious_time:.0f}s",
                    color="darkorange", fontsize=8, fontweight="bold")
        if blocked_time is not None:
            ax.axvline(blocked_time, color="red", linestyle="-", linewidth=2, alpha=0.7)
            ax.text(blocked_time + 0.3, top * 0.65, f"Bi chan\nt={blocked_time:.0f}s",
                    color="red", fontsize=8, fontweight="bold")

    fig.suptitle("Ket qua phat hien tan cong DoS (Beacon Flooding) trong VANET",
                 fontsize=13, fontweight="bold")
    fig.tight_layout()
    fig.savefig(OUTPUT_PNG, dpi=150)
    print(f"Da luu bieu do vao: {OUTPUT_PNG}")

    plt.show()


if __name__ == "__main__":
    main()
