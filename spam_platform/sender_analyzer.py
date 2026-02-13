import time
import collections
import numpy as np
from spam_platform.config import SENDER_HISTORY_SIZE

_sender_history = collections.defaultdict(list)


def record_message(sender, timestamp=None):
    ts = timestamp or time.time()
    history = _sender_history[sender]
    history.append(ts)
    if len(history) > SENDER_HISTORY_SIZE:
        _sender_history[sender] = history[-SENDER_HISTORY_SIZE:]


def analyze_sender(sender, current_timestamp=None):
    ts_now = current_timestamp or time.time()
    record_message(sender, ts_now)

    history = _sender_history.get(sender, [])
    anomalies = []
    risk_score = 0.0

    total_messages = len(history)

    if total_messages < 2:
        return {
            "sender_risk_score": 0.0,
            "anomalies": [],
            "message_count": total_messages,
            "is_new_sender": True
        }

    intervals = []
    sorted_ts = sorted(history)
    for i in range(1, len(sorted_ts)):
        intervals.append(sorted_ts[i] - sorted_ts[i - 1])

    intervals = np.array(intervals)
    mean_interval = np.mean(intervals)
    std_interval = np.std(intervals) if len(intervals) > 1 else 0

    recent_window = 60
    recent_count = sum(1 for t in sorted_ts if ts_now - t < recent_window)
    if recent_count > 5:
        anomalies.append(f"burst_detected: {recent_count} messages in last 60s")
        risk_score += min(recent_count * 0.08, 0.4)

    if std_interval > 0 and mean_interval > 0:
        for interval in intervals[-5:]:
            z = abs(interval - mean_interval) / std_interval
            if z < 0.1 and interval < 3:
                anomalies.append("automation_pattern: suspiciously regular timing")
                risk_score += 0.25
                break

    five_min_count = sum(1 for t in sorted_ts if ts_now - t < 300)
    if five_min_count > 10:
        anomalies.append(f"high_frequency: {five_min_count} messages in 5min")
        risk_score += 0.2

    if total_messages > 20 and mean_interval < 5:
        anomalies.append("flood_pattern: average interval under 5 seconds")
        risk_score += 0.3

    return {
        "sender_risk_score": round(min(risk_score, 0.95), 4),
        "anomalies": anomalies,
        "message_count": total_messages,
        "is_new_sender": total_messages <= 1,
        "avg_interval": round(mean_interval, 2) if intervals.size > 0 else None
    }


def reset_history():
    _sender_history.clear()
