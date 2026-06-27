# -*- coding: utf-8 -*-
"""
trust_engine.py
----------------
Trust Management Engine cho kịch bản tấn công DoS (Denial of Service) qua
hình thức "beacon flooding" (spam message) trong VANET.

Khác với Sybil (nhiều ID GIẢ cùng vị trí -> cần Identity_uniqueness), DoS chỉ
có 1 ID DUY NHẤT (xe B) gửi quá nhiều message/giây làm xe A quá tải xử lý ->
KHÔNG cần Identity_uniqueness, thay vào đó Rate là tín hiệu chủ đạo.

Công thức (giữ đúng framework EWMA đã dùng cho Sybil để nhất quán, chỉ đổi
thành phần & trọng số Score_message cho phù hợp với đặc trưng DoS):
    T_new = alpha * T_old + (1 - alpha) * Score_message
    Score_message = w1*Freshness + w2*Plausibility + w3*Rate + w4*Consistency

Hai tầng phản ứng (tách rời điểm trust liên tục khỏi quyết định hành động -
bài học rút ra từ project Sybil, nơi 1 con số trust duy nhất không đủ để
"quyết định" mà cần kết hợp với 1 cờ phát hiện riêng):
  - is_suspicious : dựa trực tiếp vào RATE (>5 message/giây liên tục trong
                     vài giây) -> phản ứng NHANH, không cần chờ trust giảm.
  - is_blocked     : dựa vào TRUST (trust < 0.3) -> xe A CHẶN HẲN, không xử
                     lý message từ ID đó nữa (đúng theo đề xuất ban đầu).
"""

import math
from collections import defaultdict, deque


def _euclid(pos1, pos2):
    return math.hypot(pos1[0] - pos2[0], pos1[1] - pos2[1])


class TrustEngine:
    def __init__(self, alpha=0.7, weights=None, default_trust=1.0,
                 suspicious_threshold=0.5, block_threshold=0.3,
                 normal_rate=5.0, expected_interval=1.0,
                 rate_confirm_seconds=3, history_size=50):
        self.alpha = alpha

        # Rate la tin hieu CHU DAO (0.75) vi DoS la tan cong ve TAN SO gui
        # tin, cac thanh phan khac chi mang tinh tham khao/ho tro.
        self.weights = weights or {
            "freshness": 0.05,
            "plausibility": 0.10,
            "rate": 0.75,
            "consistency": 0.10,
        }

        # Trust ban đầu = 1.0: khác Sybil (ID giả mới toanh, chưa biết gì nên
        # default=0.5 trung lập) - ở đây xe B là 1 xe ĐÃ BIẾT, đang hoạt động
        # bình thường trước khi tấn công, nên bắt đầu từ mức tin cậy đầy đủ
        # rồi SUY GIẢM dần do hành vi xấu, đúng tinh thần "reputation".
        self.default_trust = default_trust

        self.suspicious_threshold = suspicious_threshold
        self.block_threshold = block_threshold
        self.normal_rate = normal_rate                  # ngưỡng tốc độ bình thường (msg/s)
        self.expected_interval = expected_interval       # nhịp beacon chuẩn (giây)
        self.rate_confirm_seconds = rate_confirm_seconds
        self.history_size = history_size

        self.trust_scores = {}
        self.message_history = defaultdict(lambda: deque(maxlen=history_size))
        self.last_seen = {}
        self.high_rate_streak = defaultdict(int)   # số giây LIÊN TIẾP vượt ngưỡng
        self.blocked = {}                           # id -> đã bị chặn hay chưa

    # ------------------------------------------------------------------
    # Các thành phần điểm số (đều trong [0,1])
    # ------------------------------------------------------------------

    def _score_freshness(self, interval):
        """
        LƯU Ý QUAN TRỌNG: khác với Sybil (delay nhỏ = tốt), ở DoS điểm cao
        nhất khi khoảng cách giữa các message gần với nhịp beacon CHUẨN
        (expected_interval ~1s). Gửi quá nhanh (flooding) hoặc quá chậm đều
        bị trừ điểm - nếu dùng công thức kiểu "delay nhỏ là tốt" như Sybil
        thì chính hành vi flood sẽ được chấm điểm cao, phản tác dụng.
        """
        deviation = abs(interval - self.expected_interval) / self.expected_interval
        return max(0.0, 1.0 - deviation)

    def _score_plausibility(self, sender_id, pos, timestamp, max_speed=40.0):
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

    def _score_rate(self, current_rate):
        """Tỉ lệ đơn giản max_rate/current_rate, đúng tinh thần ngưỡng
        '5 message/giây' - vượt ngưỡng bao nhiêu lần thì điểm giảm bấy nhiêu."""
        if current_rate <= self.normal_rate:
            return 1.0
        return max(0.0, self.normal_rate / current_rate)

    def _score_consistency(self, sender_id, content):
        history = self.message_history[sender_id]
        if not history:
            return 1.0
        return 1.0 if history[-1]["content"] == content else 0.0

    # ------------------------------------------------------------------
    # Hàm chính: đánh giá TỔNG HỢP 1 giây mô phỏng
    # ------------------------------------------------------------------

    def evaluate_second(self, sender_id, content, pos, current_rate, timestamp):
        """
        Đánh giá TOÀN BỘ 1 giây mô phỏng cho 1 sender (vd: 1, 20 hoặc 50
        message trong giây đó), cập nhật EWMA đúng MỘT LẦN/giây dựa trên số
        liệu tổng hợp (rate, vị trí, nội dung) - KHÔNG cập nhật riêng cho
        từng message. Đây là lựa chọn thiết kế có chủ đích: một hệ thống
        phòng thủ thực tế sẽ đánh giá theo nhịp cố định, không xử lý từng
        gói tin riêng lẻ ngay lúc đang bị flood (xử lý từng gói tin là chính
        điều DoS muốn gây quá tải).

        Trả về dict: trust, score_message, rate, is_suspicious, is_blocked,
        breakdown (freshness/plausibility/rate/consistency).
        """
        # --- Theo dõi số giây LIÊN TIẾP vượt ngưỡng tốc độ bình thường ---
        if current_rate > self.normal_rate:
            self.high_rate_streak[sender_id] += 1
        else:
            self.high_rate_streak[sender_id] = 0
        is_suspicious = self.high_rate_streak[sender_id] >= self.rate_confirm_seconds

        interval = 1.0 / current_rate if current_rate > 0 else self.expected_interval
        freshness = self._score_freshness(interval)
        plausibility = self._score_plausibility(sender_id, pos, timestamp)
        rate_score = self._score_rate(current_rate)
        consistency = self._score_consistency(sender_id, content)

        w = self.weights
        score_message = (w["freshness"] * freshness + w["plausibility"] * plausibility +
                          w["rate"] * rate_score + w["consistency"] * consistency)

        t_old = self.trust_scores.get(sender_id, self.default_trust)
        trust_new = self.alpha * t_old + (1 - self.alpha) * score_message
        trust_new = min(1.0, max(0.0, trust_new))
        self.trust_scores[sender_id] = trust_new

        self.message_history[sender_id].append({"content": content, "pos": pos, "timestamp": timestamp})
        self.last_seen[sender_id] = timestamp

        if trust_new < self.block_threshold:
            self.blocked[sender_id] = True

        return {
            "trust": trust_new,
            "score_message": score_message,
            "rate": current_rate,
            "is_suspicious": is_suspicious,
            "is_blocked": self.blocked.get(sender_id, False),
            "breakdown": {
                "freshness": freshness,
                "plausibility": plausibility,
                "rate": rate_score,
                "consistency": consistency,
            },
        }

    # ------------------------------------------------------------------
    # Hàm tiện ích
    # ------------------------------------------------------------------

    def get_trust(self, sender_id):
        return self.trust_scores.get(sender_id, self.default_trust)

    def is_blocked(self, sender_id):
        return self.blocked.get(sender_id, False)

    def get_color_for_trust(self, trust_value, is_blocked=False):
        """
        Map trust score (+ trạng thái block) sang màu RGBA hiển thị SUMO-GUI:
          - is_blocked=True      -> xám đậm (đã bị chặn hoàn toàn, A không
                                     còn xử lý message từ ID này nữa)
          - trust < 0.3          -> đỏ   (nguy hiểm, sắp/sẽ bị chặn)
          - 0.3 <= trust < 0.5   -> vàng (nghi ngờ)
          - trust >= 0.5         -> xanh (đáng tin)
        """
        if is_blocked:
            return (60, 60, 60, 255)
        if trust_value < self.block_threshold:
            return (255, 0, 0, 255)
        if trust_value < self.suspicious_threshold:
            return (255, 255, 0, 255)
        return (0, 255, 0, 255)
