def build_explanation(nlp_result, sender_result, url_result, campaign_result, fusion_result, rl_result):
    reasons = []

    score = fusion_result["final_risk_score"]
    severity = fusion_result["severity"]

    tactics = nlp_result.get("detected_tactics", [])
    if tactics:
        tactic_labels = {
            "urgency_pressure": "Urgency pressure language detected",
            "threat_coercion": "Threatening language attempting coercion",
            "authority_impersonation": "Poses as authority figure or organization",
            "reward_bait": "Unsolicited reward or prize claim",
            "financial_lure": "Financial incentive manipulation",
            "currency_reference": "Direct currency or monetary reference"
        }
        for t in tactics:
            label = tactic_labels.get(t, t.replace("_", " ").title())
            reasons.append({"category": "language_analysis", "detail": label})

    if sender_result.get("anomalies"):
        for anomaly in sender_result["anomalies"][:3]:
            reasons.append({"category": "sender_behavior", "detail": anomaly})

    if sender_result.get("is_new_sender"):
        reasons.append({"category": "sender_behavior", "detail": "First message from this sender"})

    if url_result.get("reasons"):
        for reason in url_result["reasons"][:4]:
            reasons.append({"category": "url_analysis", "detail": reason.replace("_", " ")})

    if campaign_result.get("associated_campaign"):
        camp = campaign_result["associated_campaign"]
        reasons.append({
            "category": "campaign_intelligence",
            "detail": f"Linked to active spam campaign with {camp.get('cluster_size', 0)} related messages"
        })

    components = fusion_result.get("component_scores", {})
    weights = fusion_result.get("weights", {})
    # Default weights if missing (should not happen with new fusion)
    if not weights:
        from spam_platform.config import RISK_WEIGHTS
        weights = RISK_WEIGHTS

    breakdown = {
        "nlp_contribution": round(components.get("nlp", 0) * weights.get("nlp", 0.35) * 100, 1),
        "sender_contribution": round(components.get("sender", 0) * weights.get("sender", 0.15) * 100, 1),
        "url_contribution": round(components.get("url", 0) * weights.get("url", 0.30) * 100, 1),
        "campaign_contribution": round(components.get("campaign", 0) * weights.get("campaign", 0.10) * 100, 1),
        "context_contribution": round(components.get("context", 0) * weights.get("context", 0.10) * 100, 1)
    }

    action = rl_result.get("action", "UNKNOWN") if rl_result else "PENDING"

    summary_parts = []
    if score > 0.7:
        summary_parts.append("This message shows strong indicators of being a spam")
    elif score > 0.4:
        summary_parts.append("This message has some suspicious characteristics")
    else:
        summary_parts.append("This message appears relatively safe")

    if tactics:
        summary_parts.append(f"Detected manipulation tactics: {', '.join(tactics[:3])}")

    return {
        "summary": ". ".join(summary_parts),
        "risk_score": round(score, 4),
        "severity": severity,
        "recommended_action": action,
        "reasons": reasons,
        "score_breakdown": breakdown,
        "model_type": nlp_result.get("model_type", "unknown"),
        "total_signals": len(reasons)
    }
