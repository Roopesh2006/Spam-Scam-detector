import os
import json
import random
import numpy as np
from spam_platform.config import RL_CONFIG, QTABLE_PATH, SEVERITY_THRESHOLDS


class DecisionAgent:

    def __init__(self):
        self.lr = RL_CONFIG["learning_rate"]
        self.gamma = RL_CONFIG["discount_factor"]
        self.epsilon = RL_CONFIG["exploration_rate"]
        self.actions = RL_CONFIG["actions"]
        self.n_actions = len(self.actions)
        self.q_table = self._load_qtable()

    def _get_bucket(self, score):
        if score < SEVERITY_THRESHOLDS["LOW"]: return 0
        if score < SEVERITY_THRESHOLDS["MEDIUM"]: return 1
        if score < SEVERITY_THRESHOLDS["HIGH"]: return 2
        return 3

    def _state_key(self, nlp_score, url_score, sender_score, critical_flags):
        # State: (NLP_Bucket, URL_Bucket, Sender_Bucket, Has_Critical)
        b_nlp = self._get_bucket(nlp_score)
        b_url = self._get_bucket(url_score)
        b_sender = self._get_bucket(sender_score)
        b_crit = 1 if critical_flags else 0
        return f"{b_nlp}_{b_url}_{b_sender}_{b_crit}"

    def _load_qtable(self):
        if os.path.exists(QTABLE_PATH):
            try:
                with open(QTABLE_PATH, "r") as f:
                    return json.load(f)
            except Exception:
                pass
        return {}

    def _save_qtable(self):
        try:
            with open(QTABLE_PATH, "w") as f:
                json.dump(self.q_table, f, indent=2)
        except Exception:
            pass

    def _get_q_values(self, state_key):
        if state_key not in self.q_table:
            # Initialize with small random values to break ties, or zeros
            self.q_table[state_key] = [0.0] * self.n_actions
        return self.q_table[state_key]

    def select_action(self, nlp_score, url_score, sender_score, critical_flags):
        state_key = self._state_key(nlp_score, url_score, sender_score, critical_flags)
        q_values = self._get_q_values(state_key)

        if random.random() < self.epsilon:
            action_idx = random.randint(0, self.n_actions - 1)
        else:
            action_idx = int(np.argmax(q_values))

        return {
            "action": self.actions[action_idx],
            "action_index": action_idx,
            "state_key": state_key,
            "q_values": dict(zip(self.actions, [round(v, 4) for v in q_values])),
            "was_exploration": False # simplified
        }

    def apply_reward(self, state_key, action_index, reward):
        q_values = self._get_q_values(state_key)
        old_q = q_values[action_index]
        
        # Max Q for next state (simplified as current state or 0 since episodes are single-step)
        # In this context, it's a bandit problem (1-step episode), so gamma * max_next is 0
        # or we could treat "next state" as independent. Standard bandit update:
        # Q(s,a) = Q(s,a) + alpha * (reward - Q(s,a))
        
        new_q = old_q + self.lr * (reward - old_q)
        q_values[action_index] = new_q
        self.q_table[state_key] = q_values
        self._save_qtable()

        return {
            "old_q": round(old_q, 4),
            "new_q": round(new_q, 4),
            "reward": reward,
            "all_q_values": dict(zip(self.actions, [round(v, 4) for v in q_values]))
        }


    def get_state_risk_bias(self, nlp_score, url_score, sender_score, critical_flags):
        state_key = self._state_key(nlp_score, url_score, sender_score, critical_flags)
        q_values = self._get_q_values(state_key)
        # If BLOCK (idx 2) has high Q-value, return a positive bias
        # Normalize Q-value somewhat (0.2 LR means it moves slowly)
        block_q = q_values[2]
        if block_q > 0.5:
             return min(block_q * 0.1, 0.2)
        if block_q < -0.5:
             return max(block_q * 0.1, -0.2)
        return 0.0


_agent = None


def get_agent():
    global _agent
    if _agent is None:
        _agent = DecisionAgent()
    return _agent


def decide_action(nlp_score, url_score, sender_score, critical_flags):
    return get_agent().select_action(nlp_score, url_score, sender_score, critical_flags)


def apply_feedback_reward(state_key, action_index, reward):
    return get_agent().apply_reward(state_key, action_index, reward)


def get_rl_bias(nlp_score, url_score, sender_score, critical_flags):
    return get_agent().get_state_risk_bias(nlp_score, url_score, sender_score, critical_flags)

