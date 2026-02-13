import time
import hashlib
from difflib import SequenceMatcher

try:
    import networkx as nx
    NX_AVAILABLE = True
except ImportError:
    NX_AVAILABLE = False

import sqlite3
import os
from spam_platform.config import CAMPAIGN_SIMILARITY_THRESHOLD, CAMPAIGN_CLUSTER_MIN_SIZE, DB_PATH

_graph = None
_message_store = {}
_initialized = False

def _get_graph():
    global _graph, _initialized
    if _graph is None:
        if NX_AVAILABLE:
            _graph = nx.Graph()
        else:
            _graph = {"nodes": {}, "edges": []}
            
    if not _initialized:
        # Set initialized to True BEFORE calling warm_up to avoid recursion
        _initialized = True
        warm_up_from_db()
        
    return _graph

def warm_up_from_db():
    """Load historical data from DB to rebuild the campaign graph."""
    if not os.path.exists(DB_PATH):
        return
    
    try:
        conn = sqlite3.connect(DB_PATH)
        cursor = conn.cursor()
        # Get last 200 messages to build the radar (don't over-burden on startup)
        cursor.execute("SELECT message_text, sender, timestamp FROM analysis_history WHERE message_text IS NOT NULL ORDER BY id DESC LIMIT 200")
        rows = cursor.fetchall()
        conn.close()
        
        # Reverse to process from oldest to newest
        for text, sender, ts in reversed(rows):
            if text:
                register_message(text, sender, domain=None, timestamp=ts)
            
    except Exception as e:
        print(f"Error warming up campaign engine: {e}")

def _text_hash(text):
    return hashlib.md5(text.lower().strip().encode()).hexdigest()[:12]


def _similarity(text_a, text_b):
    return SequenceMatcher(None, text_a.lower(), text_b.lower()).ratio()


def register_message(text, sender, domain=None, timestamp=None):
    graph = _get_graph()
    msg_id = _text_hash(text)
    ts = timestamp or time.time()

    _message_store[msg_id] = {
        "text": text,
        "sender": sender,
        "domain": domain,
        "timestamp": ts
    }

    if not NX_AVAILABLE:
        return msg_id

    if not graph.has_node(msg_id):
        graph.add_node(msg_id, type="message", text=text[:100], ts=ts)

    sender_node = f"sender:{sender}"
    if not graph.has_node(sender_node):
        graph.add_node(sender_node, type="sender")
    graph.add_edge(msg_id, sender_node, relation="sent_by")

    if domain:
        domain_node = f"domain:{domain}"
        if not graph.has_node(domain_node):
            graph.add_node(domain_node, type="domain")
        graph.add_edge(msg_id, domain_node, relation="links_to")

    for existing_id, existing_data in _message_store.items():
        if existing_id == msg_id:
            continue
        sim = _similarity(text, existing_data["text"])
        if sim >= CAMPAIGN_SIMILARITY_THRESHOLD:
            if graph.has_node(existing_id):
                graph.add_edge(msg_id, existing_id, relation="similar", weight=sim)

    return msg_id


def detect_campaigns():
    graph = _get_graph()

    if not NX_AVAILABLE:
        return {"campaigns": [], "total_clusters": 0}

    campaigns = []
    components = list(nx.connected_components(graph))

    for idx, component in enumerate(components):
        message_nodes = [n for n in component if not n.startswith(("sender:", "domain:"))]
        if len(message_nodes) < CAMPAIGN_CLUSTER_MIN_SIZE:
            continue

        senders = set()
        domains = set()
        for node in component:
            if node.startswith("sender:"):
                senders.add(node.replace("sender:", ""))
            elif node.startswith("domain:"):
                domains.add(node.replace("domain:", ""))

        campaigns.append({
            "campaign_id": f"campaign_{idx}",
            "cluster_size": len(message_nodes),
            "unique_senders": len(senders),
            "domains": list(domains),
            "message_count": len(message_nodes),
            "risk_level": "HIGH" if len(message_nodes) > 5 else "MEDIUM"
        })

    return {"campaigns": campaigns, "total_clusters": len(campaigns)}


def get_campaign_risk(text, sender, domain=None):
    msg_id = register_message(text, sender, domain)
    campaign_data = detect_campaigns()

    risk_score = 0.0
    associated_campaign = None

    for campaign in campaign_data["campaigns"]:
        graph = _get_graph()
        if NX_AVAILABLE and graph.has_node(msg_id):
            component = nx.node_connected_component(graph, msg_id)
            msg_nodes = [n for n in component if not n.startswith(("sender:", "domain:"))]
            if len(msg_nodes) >= CAMPAIGN_CLUSTER_MIN_SIZE:
                risk_score = min(len(msg_nodes) * 0.1, 0.8)
                associated_campaign = campaign
                break

    return {
        "campaign_risk_score": round(risk_score, 4),
        "associated_campaign": associated_campaign,
        "total_active_campaigns": campaign_data["total_clusters"]
    }


def reset_graph():
    global _graph
    _graph = None
    _message_store.clear()
