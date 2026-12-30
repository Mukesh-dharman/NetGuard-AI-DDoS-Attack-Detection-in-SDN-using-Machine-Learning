# 🛡️ NetGuard AI — DDoS Detection System

Flask frontend for SDN DDoS detection using Random Forest ML model.

## Setup

```bash
pip install -r requirements.txt
```

## Configure

Set these environment variables (never put real keys in the code):
```python
TWILIO_ACCOUNT_SID
TWILIO_AUTH_TOKEN
TWILIO_FROM_NUMBER
SECRET_KEY
```

Train the model (creates `ddos.sav`):
```bash
python train.py
```

## Run

```bash
python app.py
```
Visit: http://localhost:5000

## Pages

| Route | Description |
|-------|-------------|
| `/register` | Create analyst account (with phone for SMS) |
| `/login` | Authenticate |
| `/dashboard` | Stats, charts, recent scans |
| `/predict` | Enter 13 SDN features → get prediction + alarm |
| `/history` | Full prediction log + login history (CSV export) |
| `/suggestions` | Security recommendations |

## Features

- 🔐 User auth with login history tracking
- 🔍 13-feature SDN traffic analysis
- 🚨 Visual + audio alarm for detected attacks
- 📱 Twilio SMS alerts on attack detection  
- 📊 Dashboard charts (Chart.js)
- 📋 Exportable prediction & login history
- 💡 Detailed security recommendations

## Input Features

`switch, pktcount, bytecount, dur, dur_nsec, flows, pktrate, Pairflow, port_no, tx_bytes, rx_bytes, tx_kbps, rx_kbps`
