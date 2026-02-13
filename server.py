import hashlib
import time
from fastapi import FastAPI
from fastapi.responses import HTMLResponse, FileResponse
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel
from typing import Optional

from spam_platform.input_normalizer import normalize_message
from spam_platform.nlp_detector import analyze_text
from spam_platform.sender_analyzer import analyze_sender
from spam_platform.url_analyzer import analyze_urls_from_text
from spam_platform.campaign_engine import get_campaign_risk, detect_campaigns
from spam_platform.risk_fusion import fuse_scores
from spam_platform.rl_decision import decide_action, apply_feedback_reward
from spam_platform.containment import generate_containment
from spam_platform.explainer import build_explanation
from spam_platform.feedback_store import (
    store_feedback, store_analysis, get_recent_analyses, get_stats
)

app = FastAPI(title="Spam-Scam Intelligence Platform", version="2.0.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"]
)


class AnalyzeRequest(BaseModel):
    text: str
    platform: str = "sms"
    sender: str = "unknown"


class FeedbackRequest(BaseModel):
    message_hash: str
    message_text: str
    original_score: float
    original_severity: str
    feedback_type: str
    rl_state_key: Optional[str] = None
    rl_action_index: Optional[int] = None


@app.get("/", response_class=FileResponse)
async def read_index():
    return FileResponse('dashboard.html')



@app.post("/analyze")
async def analyze_message(req: AnalyzeRequest):
    normalized = normalize_message(req.text, req.platform, req.sender)
    text = normalized["text"]

    # 1. Pipeline Execution
    nlp_result = analyze_text(text)
    sender_result = analyze_sender(req.sender)
    url_result = analyze_urls_from_text(text)

    primary_domain = None
    if url_result["details"]:
        primary_domain = url_result["details"][0].get("parsed_domain")

    campaign_result = get_campaign_risk(text, req.sender, primary_domain)

    # 2. Context Boost
    context_boost = 0.0
    if req.sender == "unknown":
        context_boost += 0.3
    if req.platform == "sms" and url_result["urls_found"] > 0:
        context_boost += 0.2

    # 3. Enhanced Fusion (Multiplicative + Sigmoid + context floors)
    from spam_platform.rl_decision import get_rl_bias
    from spam_platform.feedback_store import get_sender_history
    
    context_props = {
        "platform": req.platform,
        "unknown_sender": req.sender == "unknown" or sender_result.get("is_new_sender"),
        "sender": req.sender
    }

    # Retrieve history for escalation and repetition logic
    history = get_sender_history(req.sender)
    repetition_count = history["count"] + 1 # Include current message
    prev_score = history["last_score"]

    # Calculate RL Bias (Influences fusion based on historical feedback)
    rl_bias = get_rl_bias(
        nlp_result["semantic_risk_score"],
        url_result["url_risk_score"],
        sender_result["sender_risk_score"],
        critical_flags=False # Initial check
    )

    fusion_result = fuse_scores(
        nlp_result["semantic_risk_score"],
        sender_result["sender_risk_score"],
        url_result["url_risk_score"],
        campaign_result["campaign_risk_score"],
        min(context_boost, 1.0),
        nlp_tactics=nlp_result["detected_tactics"],
        url_reasons=url_result["reasons"],
        context_props=context_props,
        rl_bias=rl_bias,
        repetition_count=repetition_count,
        prev_score=prev_score
    )



    # 4. RL Decision (New State Space)
    # State: NLP, URL, Sender, CriticalFlags
    rl_result = decide_action(
        nlp_result["semantic_risk_score"],
        url_result["url_risk_score"],
        sender_result["sender_risk_score"],
        critical_flags=len(fusion_result["critical_flags"]) > 0
    )

    final_action = rl_result["action"]
    # SAFETY OVERRIDE: Critical severity always triggers BLOCK
    if fusion_result["severity"] == "CRITICAL" and final_action != "BLOCK":
        final_action = "BLOCK"
        rl_result["action"] = "BLOCK" # Update for consistency output
        rl_result["was_overridden"] = True

    # 5. Containment & Explanation
    containment_result = generate_containment(
        fusion_result["severity"],
        nlp_result["detected_tactics"],
        url_result["reasons"],
        sender_result.get("anomalies", []),
        campaign_result
    )

    explanation = build_explanation(
        nlp_result, sender_result, url_result,
        campaign_result, fusion_result, rl_result
    )

    # 6. Persistence
    msg_hash = hashlib.md5(text.encode()).hexdigest()[:12]

    store_analysis(
        text, req.platform, req.sender,
        fusion_result["final_risk_score"],
        fusion_result["severity"],
        rl_result["action"],
        explanation
    )

    return {
        "message_hash": msg_hash,
        "risk_score": fusion_result["final_risk_score"],
        "severity": fusion_result["severity"],
        "action": rl_result["action"],
        "explanation": explanation,
        "containment": containment_result,
        "breakdown": fusion_result["component_scores"],
        "critical_flags": fusion_result["critical_flags"],
        "detected_tactics": nlp_result["detected_tactics"],
        "url_analysis": {
            "urls_found": url_result["urls_found"],
            "risk_score": url_result["url_risk_score"],
            "reasons": url_result["reasons"]
        },
        "sender_analysis": {
            "risk_score": sender_result["sender_risk_score"],
            "anomalies": sender_result.get("anomalies", []),
            "message_count": sender_result["message_count"]
        },
        "campaign_analysis": {
            "risk_score": campaign_result["campaign_risk_score"],
            "active_campaigns": campaign_result["total_active_campaigns"]
        },
        "rl_decision": {
            "action": rl_result["action"],
            "state_key": rl_result["state_key"],
            "action_index": rl_result["action_index"],
            "q_values": rl_result["q_values"]
        },
        "model_type": nlp_result["model_type"]
    }


@app.post("/feedback")
async def submit_feedback(req: FeedbackRequest):
    store_feedback(
        req.message_hash, req.message_text,
        req.original_score, req.original_severity,
        req.feedback_type, req.rl_state_key, req.rl_action_index
    )

    # New Reward Logic
    # Action Space: ALLOW (0), FLAG (1), BLOCK (2) (approx)
    # Actions: ["ALLOW", "FLAG_FOR_REVIEW", "BLOCK"] from config
    
    action_idx = req.rl_action_index
    reward = 0.0
    
    # 0 = ALLOW, 1 = FLAG, 2 = BLOCK (Assuming order in config.py)

    if req.feedback_type == "confirm_spam":
        # System should have BLOCKED or FLAGGED
        if action_idx == 2: # BLOCK
            reward = 2.0
        elif action_idx == 1: # FLAG
            reward = 1.0
        else: # ALLOW
            reward = -3.0 # Missed spam (False Negative)
            
    elif req.feedback_type == "mark_safe":
        # System should have ALLOWED
        if action_idx == 0: # ALLOW
            reward = 1.0
        elif action_idx == 1: # FLAG
            reward = -0.5
        else: # BLOCK
            reward = -1.0 # False Positive

    rl_update = None
    if req.rl_state_key is not None and req.rl_action_index is not None:
        rl_update = apply_feedback_reward(req.rl_state_key, req.rl_action_index, reward)

    return {
        "status": "recorded",
        "feedback_type": req.feedback_type,
        "reward_applied": reward,
        "rl_update": rl_update
    }


@app.get("/dashboard/stats")
async def dashboard_stats():
    return get_stats()


@app.get("/campaigns")
async def active_campaigns():
    return detect_campaigns()


@app.get("/history")
async def analysis_history(limit: int = 30):
    return get_recent_analyses(limit)


if __name__ == "__main__":
    import uvicorn
    import os
    port = int(os.environ.get("PORT", 8000))
    uvicorn.run(app, host="0.0.0.0", port=port)

