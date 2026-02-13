import os
import sqlite3
import time
import json
from spam_platform.config import DB_PATH


def _get_connection():
    conn = sqlite3.connect(DB_PATH)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS feedback (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            message_hash TEXT,
            message_text TEXT,
            original_score REAL,
            original_severity TEXT,
            feedback_type TEXT,
            rl_state_key TEXT,
            rl_action_index INTEGER,
            timestamp REAL
        )
    """)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS analysis_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            message_text TEXT,
            platform TEXT,
            sender TEXT,
            risk_score REAL,
            severity TEXT,
            action TEXT,
            explanation TEXT,
            timestamp REAL
        )
    """)
    conn.commit()
    return conn


def store_feedback(message_hash, message_text, original_score, original_severity,
                   feedback_type, rl_state_key=None, rl_action_index=None):
    conn = _get_connection()
    try:
        conn.execute(
            """INSERT INTO feedback
               (message_hash, message_text, original_score, original_severity,
                feedback_type, rl_state_key, rl_action_index, timestamp)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
            (message_hash, message_text[:500], original_score, original_severity,
             feedback_type, rl_state_key, rl_action_index, time.time())
        )
        conn.commit()
    finally:
        conn.close()


def store_analysis(message_text, platform, sender, risk_score, severity, action, explanation):
    conn = _get_connection()
    try:
        conn.execute(
            """INSERT INTO analysis_history
               (message_text, platform, sender, risk_score, severity, action, explanation, timestamp)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
            (message_text[:500], platform, sender, risk_score, severity, action,
             json.dumps(explanation) if isinstance(explanation, dict) else str(explanation),
             time.time())
        )
        conn.commit()
    finally:
        conn.close()


def get_recent_analyses(limit=50):
    conn = _get_connection()
    try:
        cursor = conn.execute(
            """SELECT message_text, platform, sender, risk_score, severity,
                      action, explanation, timestamp
               FROM analysis_history ORDER BY timestamp DESC LIMIT ?""",
            (limit,)
        )
        rows = cursor.fetchall()
        results = []
        for row in rows:
            explanation = row[6]
            try:
                explanation = json.loads(explanation)
            except (json.JSONDecodeError, TypeError):
                pass
            results.append({
                "message_text": row[0],
                "platform": row[1],
                "sender": row[2],
                "risk_score": row[3],
                "severity": row[4],
                "action": row[5],
                "explanation": explanation,
                "timestamp": row[7]
            })
        return results
    finally:
        conn.close()


def get_sender_history(sender_id):
    conn = _get_connection()
    try:
        # Get count and last score
        row = conn.execute(
            "SELECT COUNT(*), risk_score FROM analysis_history WHERE sender = ? ORDER BY timestamp DESC LIMIT 1",
            (sender_id,)
        ).fetchone()
        
        if row and row[0] > 0:
            return {"count": row[0], "last_score": row[1] or 0.0}
        return {"count": 0, "last_score": 0.0}
    finally:
        conn.close()


def get_stats():

    conn = _get_connection()
    try:
        total = conn.execute("SELECT COUNT(*) FROM analysis_history").fetchone()[0]
        scams = conn.execute(
            "SELECT COUNT(*) FROM analysis_history WHERE severity IN ('HIGH', 'CRITICAL')"
        ).fetchone()[0]
        safe = conn.execute(
            "SELECT COUNT(*) FROM analysis_history WHERE severity = 'LOW'"
        ).fetchone()[0]
        feedback_count = conn.execute("SELECT COUNT(*) FROM feedback").fetchone()[0]
        # Precision/Recall Logic based on Feedback
        # rl_action_index: 0=ALLOW, 1=FLAG, 2=BLOCK
        # TP: confirmed spam & (FLAG or BLOCK)
        tp = conn.execute(
            "SELECT COUNT(*) FROM feedback WHERE feedback_type = 'confirm_spam' AND rl_action_index >= 1"
        ).fetchone()[0]
        # FN: confirmed spam & ALLOW
        fn = conn.execute(
            "SELECT COUNT(*) FROM feedback WHERE feedback_type = 'confirm_spam' AND rl_action_index = 0"
        ).fetchone()[0]
        # FP: marked safe & (FLAG or BLOCK)
        fp = conn.execute(
            "SELECT COUNT(*) FROM feedback WHERE feedback_type = 'mark_safe' AND rl_action_index >= 1"
        ).fetchone()[0]
        # TN: marked safe & ALLOW
        tn = conn.execute(
            "SELECT COUNT(*) FROM feedback WHERE feedback_type = 'mark_safe' AND rl_action_index = 0"
        ).fetchone()[0]

        precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
        recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
        f1 = 2 * (precision * recall) / (precision + recall) if (precision + recall) > 0 else 0.0
        fnr = fn / (tp + fn) if (tp + fn) > 0 else 0.0
        
        confirmed_scams = tp + fn
        false_positives = fp

        avg_score_row = conn.execute(
            "SELECT AVG(risk_score) FROM analysis_history"
        ).fetchone()
        avg_score = avg_score_row[0] if avg_score_row[0] is not None else 0.0

        return {


            "total_analyzed": total,
            "scams_detected": scams,
            "safe_messages": safe,
            "medium_risk": total - scams - safe,
            "feedback_received": feedback_count,
            "confirmed_scams": confirmed_scams,
            "false_positives": false_positives,
            "average_risk_score": round(avg_score, 4),
            "high_risk_rate": round(scams / max(total, 1) * 100, 1),
            "detection_rate": round(scams / max(total, 1) * 100, 1),
            "precision": round(precision, 3),

            "recall": round(recall, 3),
            "f1_score": round(f1, 3),
            "false_negative_rate": round(fnr, 3)
        }
    finally:
        conn.close()


def get_feedback_for_retraining(limit=200):
    conn = _get_connection()
    try:
        cursor = conn.execute(
            """SELECT message_text, feedback_type, original_score, timestamp
               FROM feedback ORDER BY timestamp DESC LIMIT ?""",
            (limit,)
        )
        return [
            {
                "text": row[0],
                "label": 1 if row[1] == "confirm_spam" else 0,
                "original_score": row[2],
                "timestamp": row[3]
            }
            for row in cursor.fetchall()
        ]
    finally:
        conn.close()
