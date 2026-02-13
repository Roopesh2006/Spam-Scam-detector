import math
from spam_platform.config import RISK_WEIGHTS, SEVERITY_THRESHOLDS


def compute_severity(score):
    if score < SEVERITY_THRESHOLDS["LOW"]: return "LOW"
    if score < SEVERITY_THRESHOLDS["LOW_MEDIUM"]: return "LOW_MEDIUM"
    if score < SEVERITY_THRESHOLDS["MEDIUM"]: return "MEDIUM"
    if score < SEVERITY_THRESHOLDS["HIGH"]: return "HIGH"
    return "CRITICAL"


def _sigmoid(x, k=15, x0=0.45):
    import math
    return 1 / (1 + math.exp(-k * (x - x0)))


def fuse_scores(nlp_score, sender_score, url_score, campaign_score, context_boost=0.0, 
                nlp_tactics=None, url_reasons=None, context_props=None, rl_bias=0.0,
                repetition_count=0, prev_score=0.0):
    if nlp_tactics is None: nlp_tactics = []
    if url_reasons is None: url_reasons = []
    if context_props is None: context_props = {}


    # 1. Base Score (Weighted Sum)
    weights = RISK_WEIGHTS
    raw_score = (
        nlp_score * weights["nlp"] +
        sender_score * weights["sender"] +
        url_score * weights["url"] +
        campaign_score * weights["campaign"] +
        context_boost * weights["context"]
    )

    # 2. Multiplicative Escalation (Strong Signals)
    escalator = 1.0
    if url_score > 0.6: escalator *= 1.4
    if nlp_score > 0.7: escalator *= 1.3
    if campaign_score > 0.5: escalator *= 1.2
    
    raw_score *= escalator

    # 4. Severity Floors (User Requirements A-E)
    floor_score = 0.0
    tactics_set = set(nlp_tactics)
    is_unknown = context_props.get("unknown_sender", False)

    # 3. Repetition Boost (Rule 6)
    if repetition_count > 1 and not is_unknown:
        boost = min((repetition_count - 1) * 0.05, 0.25) 
        raw_score += boost
    
    # Force Escalators (Rule 2)
    has_link = url_score > 0.3 or "SUSPICIOUS_LINK" in str(url_reasons)
    has_threat = "threat_coercion" in tactics_set
    has_otp_demand = "otp_demand" in tactics_set
    has_money_action = "financial_demand" in tactics_set
    
    is_force_escalator = has_link or has_threat or has_otp_demand or has_money_action

    critical_flags = []
    if is_force_escalator: critical_flags.append("FORCE_ESCALATOR")
    if repetition_count >= 3: critical_flags.append("REPETITION_THRESHOLD")

    predicted_score = max(raw_score, floor_score) + rl_bias
    
    # Tier-Specific Floors (Rule 4 alignment)
    is_unknown = context_props.get("unknown_sender", False)
    
    # Message-based floors apply to everyone
    if "reward_bait" in tactics_set or "authority_impersonation" in tactics_set:
        # Map to ~45% (LOW_MEDIUM/MEDIUM border)
        predicted_score = max(predicted_score, 0.48)
            
    # Reputation-based floors only for identified senders
    if not is_unknown:
        if repetition_count >= 2:
            predicted_score = max(predicted_score, 0.58) # ~65% (HIGH)
        if repetition_count >= 3:
            predicted_score = max(predicted_score, 0.68) # ~85% (CRITICAL)

    # Apply Balanced Boost for Escalators
    if is_force_escalator:
        predicted_score += 0.30

    # 5. Gradual Escalation Constraint (Rule 2)
    if prev_score < 0.10 and predicted_score > 0.60 and not is_force_escalator:
        predicted_score = 0.48 # Keep in MEDIUM range (~45%)

    # 6. Calibration (Sigmoid)
    # k=9, x0=0.5 provides a smoother but distinct transition across all 5 tiers
    final_score = _sigmoid(predicted_score, k=9, x0=0.50)

    # 7. Score Uniqueness (Rule 1)
    import hashlib
    seed = str(nlp_tactics) + str(url_reasons) + str(round(raw_score, 3))
    text_hash = int(hashlib.md5(seed.encode()).hexdigest(), 16) % 1000
    jitter = (text_hash / 20000) # 0-5% jitter
    final_score += jitter

    # Ensure difference of at least some amount but keep it small and diverse
    if abs(final_score - prev_score) < 0.05 and raw_score > 0.05:
        final_score = final_score + 0.07 

    final_score = max(0.0, min(final_score, 1.0))
    
    # Critical Flags Generation
    critical_flags = []
    if final_score >= SEVERITY_THRESHOLDS["HIGH"]:
        if "urgency_pressure" in tactics_set: critical_flags.append("URGENCY")
        if "financial_lure" in tactics_set: critical_flags.append("FINANCIAL")
        if url_score > 0.5: critical_flags.append("SUSPICIOUS_LINK")
        if "authority_impersonation" in tactics_set: critical_flags.append("IMPERSONATION")
        if "threat_coercion" in tactics_set: critical_flags.append("THREAT")
        
    severity = compute_severity(final_score)

    return {
        "final_risk_score": round(final_score, 4),
        "severity": severity,
        "component_scores": {
            "nlp": round(nlp_score, 4),
            "sender": round(sender_score, 4),
            "url": round(url_score, 4),
            "campaign": round(campaign_score, 4),
            "context": round(context_boost, 4)
        },
        "detected_tactics": nlp_tactics,
        "critical_flags": critical_flags,
        "weights": {k: round(v, 2) for k, v in weights.items()}
    }
