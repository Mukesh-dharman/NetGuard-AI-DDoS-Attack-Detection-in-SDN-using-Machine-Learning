from flask import Flask, render_template, request, redirect, url_for, session, jsonify, flash
from functools import wraps
import sqlite3, hashlib, os
from datetime import datetime
import pickle
import numpy as np
from twilio.rest import Client   # same as your working crop project

app = Flask(__name__)
app.secret_key = os.environ.get('SECRET_KEY') or os.urandom(32)

# ══════════════════════════════════════════════════════════
#  TWILIO CONFIG  ← same credentials as your crop project
# ══════════════════════════════════════════════════════════
TWILIO_ACCOUNT_SID = os.environ.get('TWILIO_ACCOUNT_SID')
TWILIO_AUTH_TOKEN  = os.environ.get('TWILIO_AUTH_TOKEN')
TWILIO_PHONE       = os.environ.get('TWILIO_FROM_NUMBER')

# Load ML model
try:
    model = pickle.load(open('ddos.sav', 'rb'))
    MODEL_LOADED = True
    print("[MODEL] ddos.sav loaded OK")
except Exception as e:
    MODEL_LOADED = False
    model = None
    print(f"[MODEL] Not loaded: {e}")

DB_PATH = 'database/ddos.db'

def init_db():
    os.makedirs('database', exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute("""CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE NOT NULL,
        email TEXT UNIQUE NOT NULL,
        password TEXT NOT NULL,
        phone TEXT,
        created_at TEXT DEFAULT CURRENT_TIMESTAMP
    )""")
    c.execute("""CREATE TABLE IF NOT EXISTS login_history (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER,
        username TEXT,
        ip_address TEXT,
        user_agent TEXT,
        status TEXT,
        timestamp TEXT DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY(user_id) REFERENCES users(id)
    )""")
    c.execute("""CREATE TABLE IF NOT EXISTS predictions (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER,
        username TEXT,
        switch TEXT, pktcount TEXT, bytecount TEXT, dur TEXT,
        dur_nsec TEXT, flows TEXT, pktrate TEXT, pairflow TEXT,
        port_no TEXT, tx_bytes TEXT, rx_bytes TEXT, tx_kbps TEXT,
        rx_kbps TEXT,
        result TEXT,
        confidence REAL,
        sms_sent INTEGER DEFAULT 0,
        timestamp TEXT DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY(user_id) REFERENCES users(id)
    )""")
    conn.commit()
    conn.close()

def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def hash_pw(pw):
    return hashlib.sha256(pw.encode()).hexdigest()

def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if 'user_id' not in session:
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return decorated

# ── SMS helper — mirrors crop project exactly ──────────────
def send_sms(to_phone, username, result, confidence):
    """
    NOTE: Twilio free accounts can only text VERIFIED numbers.
    Verify your number at: console.twilio.com → Verified Caller IDs
    """
    try:
        client = Client(TWILIO_ACCOUNT_SID, TWILIO_AUTH_TOKEN)
        msg = client.messages.create(
            body=(
                f"ALERT {username}, "
                f"DDoS {result} detected! "
                f"Confidence: {confidence}%. "
                f"Time: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}. "
                f"Check your network now!"
            ),
            from_=TWILIO_PHONE,
            to=to_phone
        )
        print(f"[SMS] OK sid={msg.sid}")
        return True
    except Exception as e:
        print(f"[SMS ERROR] {e}")
        return False

# ── AUTH ──────────────────────────────────────────────────
@app.route('/')
def index():
    return redirect(url_for('dashboard') if 'user_id' in session else url_for('login'))

@app.route('/register', methods=['GET','POST'])
def register():
    if request.method == 'POST':
        username = request.form['username'].strip()
        email    = request.form['email'].strip()
        password = request.form['password']
        phone    = request.form.get('phone','').strip()
        conn = get_db()
        try:
            conn.execute("INSERT INTO users(username,email,password,phone) VALUES(?,?,?,?)",
                         (username, email, hash_pw(password), phone))
            conn.commit()
            flash('Account created! Please log in.', 'success')
            return redirect(url_for('login'))
        except sqlite3.IntegrityError:
            flash('Username or email already exists.', 'error')
        finally:
            conn.close()
    return render_template('register.html')

@app.route('/login', methods=['GET','POST'])
def login():
    if request.method == 'POST':
        username = request.form['username'].strip()
        password = request.form['password']
        ip = request.remote_addr
        ua = request.headers.get('User-Agent','')
        conn = get_db()
        user = conn.execute(
            "SELECT * FROM users WHERE username=? AND password=?",
            (username, hash_pw(password))
        ).fetchone()
        if user:
            session['user_id']  = user['id']
            session['username'] = user['username']
            conn.execute(
                "INSERT INTO login_history(user_id,username,ip_address,user_agent,status) VALUES(?,?,?,?,?)",
                (user['id'], username, ip, ua, 'SUCCESS')
            )
            conn.commit()
            conn.close()
            return redirect(url_for('dashboard'))
        else:
            conn.execute(
                "INSERT INTO login_history(user_id,username,ip_address,user_agent,status) VALUES(?,?,?,?,?)",
                (None, username, ip, ua, 'FAILED')
            )
            conn.commit()
            conn.close()
            flash('Invalid username or password.', 'error')
    return render_template('login.html')

@app.route('/logout')
def logout():
    session.clear()
    return redirect(url_for('login'))

# ── DASHBOARD ─────────────────────────────────────────────
@app.route('/dashboard')
@login_required
def dashboard():
    conn = get_db()
    uid  = session['user_id']
    total   = conn.execute("SELECT COUNT(*) FROM predictions WHERE user_id=?", (uid,)).fetchone()[0]
    attacks = conn.execute("SELECT COUNT(*) FROM predictions WHERE user_id=? AND result='Malicious'", (uid,)).fetchone()[0]
    benign  = total - attacks
    recent  = conn.execute("SELECT * FROM predictions WHERE user_id=? ORDER BY timestamp DESC LIMIT 5", (uid,)).fetchall()
    logins  = conn.execute("SELECT * FROM login_history WHERE user_id=? ORDER BY timestamp DESC LIMIT 5", (uid,)).fetchall()
    conn.close()
    rate = round((attacks/total*100) if total else 0, 1)
    return render_template('dashboard.html', total=total, attacks=attacks,
                           benign=benign, recent=recent, logins=logins, rate=rate)

# ── PREDICTION ────────────────────────────────────────────
@app.route('/predict', methods=['GET','POST'])
@login_required
def predict():
    result = None
    if request.method == 'POST':
        fields = ['switch','pktcount','bytecount','dur','dur_nsec','flows',
                  'pktrate','Pairflow','port_no','tx_bytes','rx_bytes','tx_kbps','rx_kbps']
        vals = [request.form.get(f, 0) for f in fields]

        label    = 'Benign'
        conf     = 0.0
        sms_sent = 0

        if MODEL_LOADED:
            try:
                arr   = np.array([float(v) for v in vals]).reshape(1, -1)
                pred  = model.predict(arr)[0]
                proba = model.predict_proba(arr)[0]
                conf  = round(float(max(proba)) * 100, 2)
                label = 'Malicious' if int(pred) == 1 else 'Benign'
            except Exception as ex:
                print(f"[PREDICT ERROR] {ex}")
                label = 'Error'
        else:
            label = 'Error'
            flash('Model not loaded. Run: python train.py', 'error')

        # Send SMS — always fetch phone from DB (not session)
        if label == 'Malicious':
            conn_u   = get_db()
            user_row = conn_u.execute(
                "SELECT phone FROM users WHERE id=?", (session['user_id'],)
            ).fetchone()
            conn_u.close()
            phone = user_row['phone'] if user_row and user_row['phone'] else ''
            if phone:
                sms_sent = 1 if send_sms(phone, session['username'], label, conf) else 0
            else:
                print("[SMS] User has no phone registered")

        # Save prediction
        conn = get_db()
        conn.execute(
            """INSERT INTO predictions
               (user_id,username,switch,pktcount,bytecount,dur,dur_nsec,
                flows,pktrate,pairflow,port_no,tx_bytes,rx_bytes,tx_kbps,
                rx_kbps,result,confidence,sms_sent)
               VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (session['user_id'], session['username'], *vals, label, conf, sms_sent)
        )
        conn.commit()
        conn.close()
        result = {'label': label, 'confidence': conf, 'sms_sent': sms_sent}

    return render_template('predict.html', result=result)

# ── HISTORY ───────────────────────────────────────────────
@app.route('/history')
@login_required
def history():
    conn   = get_db()
    uid    = session['user_id']
    preds  = conn.execute("SELECT * FROM predictions WHERE user_id=? ORDER BY timestamp DESC", (uid,)).fetchall()
    logins = conn.execute("SELECT * FROM login_history WHERE user_id=? ORDER BY timestamp DESC", (uid,)).fetchall()
    conn.close()
    return render_template('history.html', predictions=preds, logins=logins)

# ── SUGGESTIONS ───────────────────────────────────────────
@app.route('/suggestions')
@login_required
def suggestions():
    return render_template('suggestions.html')

# ── API chart data ─────────────────────────────────────────
@app.route('/api/chart-data')
@login_required
def chart_data():
    conn = get_db()
    uid  = session['user_id']
    rows = conn.execute(
        """SELECT DATE(timestamp) as d, result, COUNT(*) as cnt
           FROM predictions WHERE user_id=?
           GROUP BY d, result ORDER BY d DESC LIMIT 30""",
        (uid,)
    ).fetchall()
    conn.close()
    return jsonify([dict(r) for r in rows])

if __name__ == '__main__':
    init_db()
    app.run(debug=True, port=5000)
