import re
import numpy as np
import textstat

try:
    import nltk
    nltk.download("punkt", quiet=True)
    nltk.download("punkt_tab", quiet=True)
    nltk.download("stopwords", quiet=True)
    from nltk.corpus import stopwords
    STOP_WORDS = set(stopwords.words("english"))
except Exception:
    STOP_WORDS = set()

from spam_platform.config import (
    URGENCY_WORDS, TIME_WORDS, MONEY_WORDS, WIN_WORDS,
    CURRENCY_SYMBOLS, AUTHORITY_WORDS, THREAT_WORDS,
    FINETUNED_MODEL_PATH, MODEL_NAME
)

_transformer_model = None
_transformer_tokenizer = None
_transformer_available = False


def _load_transformer():
    global _transformer_model, _transformer_tokenizer, _transformer_available
    if _transformer_model is not None:
        return _transformer_available

    try:
        import os
        from transformers import AutoTokenizer, AutoModelForSequenceClassification
        import torch

        model_path = FINETUNED_MODEL_PATH if os.path.exists(FINETUNED_MODEL_PATH) else MODEL_NAME

        _transformer_tokenizer = AutoTokenizer.from_pretrained(model_path)
        _transformer_model = AutoModelForSequenceClassification.from_pretrained(model_path, num_labels=2)
        _transformer_model.eval()
        _transformer_available = True
    except Exception as e:
        print(f"Transformer not available, using rule-based fallback: {e}")
        _transformer_available = False

    return _transformer_available


def _count_matches(text, word_list):
    text_lower = text.lower()
    return sum(1 for word in word_list if word in text_lower)


def extract_features(text):
    if not isinstance(text, str):
        text = str(text) if text is not None else ""

    words = text.split()
    word_count = len(words)

    features = {
        "urgency_count": _count_matches(text, URGENCY_WORDS),
        "time_sensitive_count": _count_matches(text, TIME_WORDS),
        "caps_count": sum(1 for c in text if c.isupper()),
        "exclamation_count": text.count("!"),
        "has_currency": 1 if any(s in text for s in CURRENCY_SYMBOLS) else 0,
        "money_word_count": _count_matches(text, MONEY_WORDS),
        "win_word_count": _count_matches(text, WIN_WORDS),
        "authority_count": _count_matches(text, AUTHORITY_WORDS),
        "threat_count": _count_matches(text, THREAT_WORDS),
        "char_count": len(text),
        "word_count": word_count,
        "avg_word_length": sum(len(w) for w in words) / word_count if word_count else 0,
        "has_url": 1 if re.search(r"https?://\S+|www\.\S+", text) else 0,
        "has_phone": 1 if re.search(
            r"\+?\d{1,4}?[-.\s]?\(?\d{1,3}?\)?[-.\s]?\d{1,4}[-.\s]?\d{1,4}[-.\s]?\d{1,9}", text
        ) else 0,
        "has_email": 1 if re.search(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}", text) else 0,
    }

    try:
        features["readability_score"] = textstat.flesch_reading_ease(text)
    except Exception:
        features["readability_score"] = 50.0

    if STOP_WORDS and word_count > 0:
        stop_count = sum(1 for w in words if w.lower() in STOP_WORDS)
        features["stop_word_ratio"] = stop_count / word_count
    else:
        features["stop_word_ratio"] = 0.0

    try:
        features["sentence_count"] = len(nltk.sent_tokenize(text))
    except Exception:
        features["sentence_count"] = max(1, text.count(".") + text.count("!") + text.count("?"))

    return features


def _rule_based_score(features, text=""):
    score = 0.0
    text_lower = text.lower() if text else ""

    # 1. Detect Actionable Demands vs Passive Mentions using word boundaries
    demand_words = ["pay", "transfer", "send", "verify", "update", "click", "claim", "provide", "give", "deposit", "buy", "wire", "enter", "invest", "go", "use", "take", "help", "need"]
    demand_pattern = r"\b(" + "|".join(demand_words) + r")\b"
    soft_phrases = ["would you like", "could you", "if you want", "interested in", "options for", "regarding a"]
    
    has_demand = bool(re.search(demand_pattern, text_lower))
    is_passive = any(s in text_lower for s in soft_phrases)

    # 2. Category Weights (More granular weights)
    urgency_weight = min(features["urgency_count"] * 0.15, 0.45)
    threat_weight = min(features["threat_count"] * 0.28, 0.65)
    money_weight = min(features["money_word_count"] * 0.20, 0.50)
    win_weight = min(features["win_word_count"] * 0.25, 0.55)
    authority_weight = min(features["authority_count"] * 0.15, 0.40)

    base_sum = urgency_weight + threat_weight + money_weight + win_weight + authority_weight
    
    # 3. Apply Action/Mention Logic (Rule 3)
    # If it's just mentions without demands and no high urgency, reduce
    if not has_demand and urgency_weight < 0.2:
        # Instead of 0.35, use 0.6 to avoid making clear lures disappear
        base_sum *= 0.6
    
    if is_passive:
        base_sum *= 0.6 
        
    score += base_sum

    # Bonus for sketchy persuasion
    if "guaranteed" in text_lower or "100%" in text_lower:
        score += 0.20

    # 4. Critical Escalators (Rule 4)
    # OTP Logic: Demand vs notification
    is_otp = "otp" in text_lower or "one time password" in text_lower
    if is_otp:
        if has_demand or urgency_weight > 0.1 or threat_weight > 0.1:
            score = max(score, 0.85) # Phishing Demand
        else:
            return 0.015 # Legitimate OTP
    
    # Financial Action Logic (Send, Transfer, Pay, Deposit)
    money_triggers = ["transfer", "send", "pay", "deposit", "provide", "wire", "invest", "enter"]
    has_money_action = any(m in text_lower for m in money_triggers)
    has_currency = features["has_currency"] or any(s in text for s in ["rs", "inr"])
    
    if has_money_action and (has_currency or "account" in text_lower):
        if has_demand: 
            score = max(score, 0.78)
        else:
            score = max(score, 0.45) # At least medium for unsolicited investment lures

    # 5. Supplementary Flags
    if features["has_currency"] and has_demand:
        score += 0.10
    if features["exclamation_count"] > 1:
        score += 0.05
    if features["has_url"]:
        score += 0.15
    if features["has_phone"]:
        score += 0.10

    # 6. Normalization
    caps_ratio = features["caps_count"] / max(features["char_count"], 1)
    if caps_ratio > 0.35:
        score += 0.15

    return min(score, 0.99)


def analyze_text(text):
    features = extract_features(text)
    text_lower = text.lower()

    transformer_used = False
    if _load_transformer() and _transformer_available:
        try:
            import torch
            inputs = _transformer_tokenizer(
                text, return_tensors="pt", truncation=True,
                max_length=256, padding=True
            )
            with torch.no_grad():
                outputs = _transformer_model(**inputs)
                probs = torch.softmax(outputs.logits, dim=-1)
                semantic_score = probs[0][1].item()
                transformer_used = True
        except Exception:
            semantic_score = _rule_based_score(features, text)
    else:
        semantic_score = _rule_based_score(features, text)

    detected_tactics = []
    if features["urgency_count"] > 0:
        detected_tactics.append("urgency_pressure")
    if features["threat_count"] > 0:
        detected_tactics.append("threat_coercion")
    if features["authority_count"] > 0:
        detected_tactics.append("authority_impersonation")
    if features["win_word_count"] > 0:
        detected_tactics.append("reward_bait")
    
    # Explicit Financial Distinction
    has_money = features["money_word_count"] > 0 or features["has_currency"] or "invest" in text_lower or "₹" in text_lower or "rs" in text_lower
    # Consistent demands list with regex word boundaries
    demand_words = ["pay", "transfer", "send", "verify", "update", "click", "claim", "provide", "give", "deposit", "wire", "buy", "enter", "invest", "go", "use", "take", "help", "need"]
    demand_pattern = r"\b(" + "|".join(demand_words) + r")\b"
    has_demand = bool(re.search(demand_pattern, text_lower))
    
    if has_money:
        if has_demand:
            detected_tactics.append("financial_demand")
        else:
            detected_tactics.append("financial_mention")

    if "otp" in text_lower or "one time password" in text_lower:
        if has_demand or features["urgency_count"] > 0 or features["threat_count"] > 0:
            detected_tactics.append("otp_demand")
        else:
            detected_tactics.append("otp_notification")

    return {
        "semantic_risk_score": round(semantic_score, 4),
        "features": features,
        "detected_tactics": detected_tactics,
        "model_type": "transformer" if transformer_used else "rule_based"
    }

