import os

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATA_DIR = os.path.join(BASE_DIR, "data")
MODEL_DIR = os.path.join(BASE_DIR, "models")

os.makedirs(DATA_DIR, exist_ok=True)
os.makedirs(MODEL_DIR, exist_ok=True)

DB_PATH = os.path.join(DATA_DIR, "feedback.db")
QTABLE_PATH = os.path.join(DATA_DIR, "qtable.json")
CAMPAIGN_GRAPH_PATH = os.path.join(DATA_DIR, "campaign_graph.gpickle")

MODEL_NAME = "distilbert-base-uncased"
FINETUNED_MODEL_PATH = os.path.join(MODEL_DIR, "scam_detector_bert")

URGENCY_WORDS = [
    "urgent", "immediately", "now", "quick", "hurry",
    "limited", "expire", "deadline", "alert", "warning",
    "asap", "final", "last chance", "act fast", "don't delay"
]

TIME_WORDS = ["today", "tomorrow", "hours", "minutes", "seconds"]

MONEY_WORDS = [
    "dollar", "usd", "cash", "prize", "investment", "invest", "earn",
    "profit", "income", "bitcoin", "btc", "wallet", "account", "credit", "debit",
    "transaction", "funds", "transfer", "pay", "payment", "fee", "cost", "charge",
    "10k", "5k", "2k", "100k", "release"
]

WIN_WORDS = [
    "congratulations", "won", "winner", "selected", "claim", "exclusive", "gift",
    "reward"
]

CURRENCY_SYMBOLS = ["$", "£", "€", "₹", "₩", "¥"]

AUTHORITY_WORDS = [
    "irs", "fbi", "government", "security", "verification", "support", "service",
    "admin", "administrator", "police", "court", "legal", "customs",
    "dhl", "fedex", "ups", "usps", "amazon", "delivery", "package", "shipment",
    "tracking", "courier", "kyc", "pan", "aadhaar", "document", "update"
]

THREAT_WORDS = [
    "suspended", "locked", "banned", "terminate", "close",
    "compromised", "arrest", "jail", "warrant",
    "prosecution", "lawsuit", "detained"
]

SUSPICIOUS_TLDS = [
    ".xyz", ".top", ".club", ".work", ".click", ".link",
    ".info", ".buzz", ".gq", ".ml", ".tk", ".ga", ".cf",
    ".pw", ".cc", ".bid", ".stream", ".racing"
]

RISK_WEIGHTS = {
    "nlp": 0.35,
    "sender": 0.15,
    "url": 0.30,
    "campaign": 0.10,
    "context": 0.10
}

SEVERITY_THRESHOLDS = {
    "LOW": 0.10,
    "LOW_MEDIUM": 0.30,
    "MEDIUM": 0.55,
    "HIGH": 0.80,
    "CRITICAL": 0.80
}

RL_CONFIG = {
    "learning_rate": 0.1,
    "discount_factor": 0.95,
    "exploration_rate": 0.15,
    "risk_buckets": 4,
    "actions": ["ALLOW", "FLAG_FOR_REVIEW", "BLOCK"]
}

SENDER_HISTORY_SIZE = 500
CAMPAIGN_SIMILARITY_THRESHOLD = 0.6
CAMPAIGN_CLUSTER_MIN_SIZE = 2
