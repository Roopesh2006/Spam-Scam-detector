def generate_containment(severity, detected_tactics, url_reasons, sender_anomalies, campaign_data):
    actions = []

    if severity in ("CRITICAL", "HIGH"):
        actions.append({
            "action": "block_message",
            "priority": "immediate",
            "reason": "Risk level exceeds safe threshold"
        })

    if sender_anomalies:
        actions.append({
            "action": "isolate_sender",
            "priority": "high",
            "reason": f"Sender anomalies detected: {', '.join(sender_anomalies[:3])}"
        })

    if url_reasons:
        link_threats = [r for r in url_reasons if r not in ("parse_error",)]
        if link_threats:
            actions.append({
                "action": "quarantine_links",
                "priority": "high",
                "reason": f"Suspicious link indicators: {', '.join(link_threats[:3])}"
            })

    if campaign_data and campaign_data.get("associated_campaign"):
        campaign = campaign_data["associated_campaign"]
        actions.append({
            "action": "flag_campaign_cluster",
            "priority": "medium",
            "reason": f"Part of active campaign ({campaign.get('cluster_size', 0)} linked messages)"
        })

        if campaign.get("domains"):
            actions.append({
                "action": "domain_watchlist",
                "priority": "medium",
                "reason": f"Monitor domains: {', '.join(campaign['domains'][:5])}"
            })

    tactic_actions = {
        "authority_impersonation": "Verify sender identity through official channels",
        "threat_coercion": "Do not respond to threats. Contact institution directly",
        "reward_bait": "Ignore unsolicited prize claims",
        "urgency_pressure": "Legitimate services rarely impose extreme time pressure",
        "financial_lure": "Never share financial details via message"
    }

    user_guidance = []
    for tactic in detected_tactics:
        if tactic in tactic_actions:
            user_guidance.append(tactic_actions[tactic])

    if not actions:
        actions.append({
            "action": "monitor",
            "priority": "low",
            "reason": "No immediate containment needed"
        })

    return {
        "containment_actions": actions,
        "user_guidance": user_guidance if user_guidance else ["No specific guidance needed"],
        "escalation_required": severity == "CRITICAL"
    }
