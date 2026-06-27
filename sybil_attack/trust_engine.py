# -*- coding: utf-8 -*-
"""
trust_engine.py
----------------
Module quản lý độ tin cậy (Trust Management) cho các message V2V trong VANET.
Đây là "bộ não" chạy trên xe A để đánh giá message nhận được từ các xe khác
và phát hiện tấn công Sybil (1 thiết bị vật lý giả mạo thành nhiều ID).

Công thức cập nhật trust (EWMA - trung bình trượt có trọng số):
    T_new = alpha * T_old + (1 - alpha) * Score_message

Score_message được tổng hợp từ 5 thành phần:
    Score_message = w1*Freshness + w2*Plausibility + w3*Rate
                   + w4*Consistency + w5*Identity_uniqueness
"""

import math
import random
from collections import defaultdict, deque

# Seed cố định để đảm bảo kết quả mô phỏng lặp lại được
random.seed(42)


def _euclid(pos1, pos2):
    """Khoảng cách Euclid giữa 2 điểm (x, y)."""
    return math.hypot(pos1[0] - pos2[0], pos1[1] - pos2[1])


class TrustEngine:
    """
    Bộ máy đánh giá trust, được xe A khởi tạo và dùng để xử lý mọi message
    V2V nhận được từ các xe lân cận (kể cả các ID giả do tấn công Sybil).
    """

    def __init__(self, alpha=0.7, weights=None, default_trust=0.5,
                 sybil_threshold=0.3, history_size=20, confirm_streak=6):
        # alpha: trọng số ưu tiên cho trust cũ (giá trị lớn -> trust thay đổi chậm,
        # khó bị 1 message đơn lẻ làm dao động mạnh)
        self.alpha = alpha

        # Trọng số cho từng thành phần điểm số. Identity_uniqueness được cho
        # trọng số cao nhất (0.40) vì đây là dấu hiệu đặc trưng nhất của Sybil
        # attack: nhiều ID báo cáo vị trí trùng nhau tại cùng thời điểm.
        self.weights = weights or {
            "freshness": 0.10,
            "plausibility": 0.15,
            "rate": 0.20,
            "consistency": 0.15,
            "identity_uniqueness": 0.40,
        }

        self.default_trust = default_trust
        self.sybil_threshold = sybil_threshold  # trust dưới ngưỡng này -> nghi vấn Sybil

        # Số lần liên tiếp phải phát hiện "trùng vị trí + cùng nội dung + cùng
        # thời điểm" với >=2 ID khác trước khi KHẲNG ĐỊNH là Sybil. Việc yêu cầu
        # tính liên tục (persistence) giúp tránh báo động giả chỉ vì 1 lần
        # trùng ngẫu nhiên, đồng thời tạo ra độ trễ phát hiện hợp lý giống hệ
        # thống IDS thực tế (ví dụ: tấn công bắt đầu t=10s, hệ thống cần vài
        # giây quan sát liên tục mới khẳng định -> phát hiện ở t=15s).
        self.confirm_streak = confirm_streak

        self.history_size = history_size

        self.trust_scores = {}                          # id -> trust hiện tại
        self.message_history = defaultdict(lambda: deque(maxlen=history_size))
        self.first_seen = {}                             # id -> timestamp xuất hiện lần đầu
        self.last_seen = {}                              # id -> timestamp của message gần nhất
        self.message_count_window = defaultdict(list)    # id -> list timestamp (tính Rate)
        self.overlap_streak = defaultdict(int)            # id -> số bước liên tiếp bị nghi trùng lặp
        self.sybil_flags = {}                            # id -> True/False đã bị KHẲNG ĐỊNH Sybil

    # ------------------------------------------------------------------
    # Các hàm tính từng thành phần điểm số (đều trả về giá trị trong [0,1])
    # ------------------------------------------------------------------

    def _score_freshness(self, sender_id, timestamp, max_delay=2.0):
        """Message càng đến gần thời điểm message trước đó thì freshness càng cao."""
        last = self.last_seen.get(sender_id)
        if last is None:
            return 1.0
        delay = timestamp - last
        if delay < 0:
            return 0.5  # message đến sai thứ tự thời gian
        return max(0.0, 1.0 - delay / max_delay)

    def _score_plausibility(self, sender_id, pos, timestamp, max_speed=40.0):
        """
        Kiểm tra tính hợp lý vật lý: từ vị trí message trước đến vị trí hiện tại,
        vận tốc suy ra được phải nằm trong giới hạn hợp lý (<= max_speed m/s).
        """
        history = self.message_history[sender_id]
        if not history:
            return 1.0
        last_msg = history[-1]
        dt = timestamp - last_msg["timestamp"]
        if dt <= 0:
            return 0.5
        implied_speed = _euclid(last_msg["pos"], pos) / dt
        if implied_speed <= max_speed:
            return 1.0
        return max(0.0, max_speed / implied_speed)

    def _score_rate(self, sender_id, timestamp, window=5.0, max_msgs=5):
        """Phát hiện flooding: gửi quá nhiều message trong khoảng `window` giây gần nhất."""
        ts_list = self.message_count_window[sender_id]
        ts_list.append(timestamp)
        ts_list[:] = [t for t in ts_list if timestamp - t <= window]
        count = len(ts_list)
        if count <= max_msgs:
            return 1.0
        return max(0.0, max_msgs / count)

    def _score_consistency(self, sender_id, content):
        """
        Nội dung message có nhất quán với lịch sử của ID này không.
        Nếu nội dung thay đổi liên tục bất hợp lý -> điểm thấp.
        """
        history = self.message_history[sender_id]
        if not history:
            return 1.0
        match_count = sum(1 for m in history if m["content"] == content)
        return match_count / len(history)

    def _score_identity_uniqueness(self, sender_id, pos, timestamp,
                                    active_messages, radius=5.0, time_window=1.0,
                                    cluster_size=3):
        """
        Đo độ "độc nhất" của danh tính: nếu có nhiều ID KHÁC cũng báo cáo vị trí
        rất gần (trong bán kính `radius` mét) tại cùng thời điểm (sai số
        `time_window` giây) -> nghi vấn các ID này thực chất là 1 thiết bị
        giả mạo thành nhiều danh tính (Sybil). Độ độc nhất giảm tuyến tính theo
        số ID trùng vị trí, về 0 khi đạt `cluster_size` ID trùng (vd: cụm 4 ID
        giả B1-B4 thì mỗi ID đều thấy 3 ID khác trùng -> uniqueness = 0).
        """
        nearby_ids = set()
        for msg in active_messages:
            if msg["id"] == sender_id:
                continue
            if abs(msg["timestamp"] - timestamp) <= time_window:
                if _euclid(msg["pos"], pos) <= radius:
                    nearby_ids.add(msg["id"])
        n_nearby = len(nearby_ids)
        return max(0.0, 1.0 - n_nearby / float(cluster_size))

    # ------------------------------------------------------------------
    # Hàm chính: đánh giá 1 message
    # ------------------------------------------------------------------

    def evaluate_message(self, message, active_messages):
        """
        Đánh giá 1 message V2V, cập nhật trust score cho sender và kiểm tra Sybil.

        message: dict {"id", "content", "pos", "timestamp"}
        active_messages: list tất cả message nhận được trong cùng bước thời gian
                          hiện tại (dùng để tính Identity_uniqueness)

        Trả về: (trust_new, score_message, is_sybil, score_breakdown)
        """
        sender_id = message["id"]
        pos = message["pos"]
        timestamp = message["timestamp"]
        content = message["content"]

        # Ghi nhận thời điểm ID này xuất hiện lần đầu (để phát hiện "ID mới
        # xuất hiện đột ngột" trong detect_sybil)
        if sender_id not in self.first_seen:
            self.first_seen[sender_id] = timestamp

        f = self._score_freshness(sender_id, timestamp)
        p = self._score_plausibility(sender_id, pos, timestamp)
        r = self._score_rate(sender_id, timestamp)
        c = self._score_consistency(sender_id, content)
        u = self._score_identity_uniqueness(sender_id, pos, timestamp, active_messages)

        w = self.weights
        score_message = (w["freshness"] * f + w["plausibility"] * p +
                          w["rate"] * r + w["consistency"] * c +
                          w["identity_uniqueness"] * u)

        t_old = self.trust_scores.get(sender_id, self.default_trust)
        t_new = self.alpha * t_old + (1 - self.alpha) * score_message
        t_new = min(1.0, max(0.0, t_new))

        self.trust_scores[sender_id] = t_new
        self.message_history[sender_id].append(message)
        self.last_seen[sender_id] = timestamp

        is_sybil = self.detect_sybil(sender_id, message, active_messages, t_new)

        breakdown = {
            "freshness": f,
            "plausibility": p,
            "rate": r,
            "consistency": c,
            "identity_uniqueness": u,
        }
        return t_new, score_message, is_sybil, breakdown

    # ------------------------------------------------------------------
    # Phát hiện Sybil: kết hợp nhiều dấu hiệu
    # ------------------------------------------------------------------

    def detect_sybil(self, sender_id, message, active_messages, trust_value):
        """
        Tổng hợp các dấu hiệu Sybil cho 1 message:
          1. Vị trí trùng (trong bán kính nhỏ) với ID khác tại cùng thời điểm
          2. Nội dung message giống hệt ID khác đó (cùng tin giả)
          3. Cùng timestamp (sai số nhỏ)
          4. ID mới xuất hiện đột ngột (chỉ mang tính cảnh báo sớm, ghi log)

        Một ID chỉ được KHẲNG ĐỊNH là Sybil khi dấu hiệu trùng lặp (1)+(2)+(3)
        với >=2 ID khác xảy ra LIÊN TỤC trong `confirm_streak` bước thời gian
        (tránh báo động giả từ 1 lần trùng ngẫu nhiên). Đây là lý do hệ thống
        cần vài giây quan sát mới "chốt" được Sybil, dù dấu hiệu bất thường đã
        xuất hiện ngay từ bước đầu tiên.
        """
        pos = message["pos"]
        timestamp = message["timestamp"]
        content = message["content"]

        overlapping_ids = []
        for msg in active_messages:
            if msg["id"] == sender_id:
                continue
            same_time = abs(msg["timestamp"] - timestamp) <= 1.0
            same_pos = _euclid(msg["pos"], pos) <= 5.0
            same_content = msg["content"] == content
            if same_time and same_pos and same_content:
                overlapping_ids.append(msg["id"])

        has_overlap = len(overlapping_ids) >= 2

        if has_overlap:
            self.overlap_streak[sender_id] += 1
        else:
            self.overlap_streak[sender_id] = 0

        confirmed = self.overlap_streak[sender_id] >= self.confirm_streak
        flagged = confirmed or (has_overlap and trust_value < self.sybil_threshold)

        self.sybil_flags[sender_id] = flagged
        return flagged

    # ------------------------------------------------------------------
    # Hàm tiện ích
    # ------------------------------------------------------------------

    def get_trust(self, sender_id):
        return self.trust_scores.get(sender_id, self.default_trust)

    def is_newly_seen(self, sender_id, timestamp, window=1.0):
        """ID này có vừa xuất hiện lần đầu trong vài giây gần đây không
        (dấu hiệu "ID mới xuất hiện đột ngột" - dùng để cảnh báo sớm/ghi log)."""
        return (timestamp - self.first_seen.get(sender_id, timestamp)) <= window

    def get_color_for_trust(self, trust_value, is_sybil=False):
        """
        Map trust score (+ cờ Sybil) sang màu RGBA hiển thị trên SUMO-GUI:
          - is_sybil=True hoặc trust < 0.4 -> đỏ   (không đáng tin / Sybil detected)
          - 0.4 <= trust < 0.7             -> vàng (nghi ngờ)
          - trust >= 0.7                   -> xanh lá (đáng tin)
        """
        if is_sybil or trust_value < 0.4:
            return (255, 0, 0, 255)
        elif trust_value < 0.7:
            return (255, 255, 0, 255)
        else:
            return (0, 255, 0, 255)
