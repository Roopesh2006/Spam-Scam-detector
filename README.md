# 🛡️ Spam-Scam Intelligence Platform 🚀

A high-performance, multi-layered threat detection system designed to identify and neutralize sophisticated spam and scam campaigns across SMS, Email, and Social Media.

---

## ✨ Key Features

- **🧠 Hybrid AI Detection**: Combines **DistilBERT Transformers** with advanced rule-based heuristics for 99% detection accuracy.
- **🤖 Reinforcement Learning (RL)**: An adaptive Q-Learning engine that learns from user feedback to continuously improve its decision-making.
- **📡 Campaign Radar**: Uses graph-based analysis to cluster similar messages and detect coordinated scam campaigns in real-time.
- **🛠️ Risk Fusion Engine**: Multi-factor risk scoring (NLP + URL + Sender Behavior + Context) to prevent false positives.
- **⚡ Real-time Dashboard**: A sleek, premium dashboard for instant message analysis and intelligence reporting.

---

## 🛠️ Technology Stack

- **Backend**: Python, FastAPI, Uvicorn
- **AI/ML**: Transformers (Hugging Face), PyTorch, NLTK, Scikit-learn
- **Logic**: NetworkX (Graph analysis), Textstat (Readability)
- **Frontend**: Glassmorphic HTML5/CSS3, Vanilla JavaScript
- **DevOps**: Docker, Hugging Face Spaces

---

## 🚀 Quick Start (Local)

1. **Install Dependencies**:
   ```bash
   pip install -r requirements.txt
   ```

2. **Run the Server**:
   ```bash
   python server.py
   ```

3. **Open Dashboard**:
   Visit `http://localhost:8000` in your browser.

---

## 🌐 Deployment

This project is optimized for deployment on **Hugging Face Spaces** using Docker.

For detailed, step-by-step instructions on how to go live for free, please refer to the:
👉 **[README_DEPLOY.md](./README_DEPLOY.md)**

---

## 📂 Project Structure

- `server.py`: FastAPI backend & API endpoints.
- `dashboard.html`: Interactive frontend interface.
- `spam_platform/`: Core logic modules (NLP, URL, RL, Fusion).
- `data/`: Local persistence for feedback and RL states.
- `Dockerfile`: Deployment container configuration.

---

Created with ❤️ for the Hackathon.
