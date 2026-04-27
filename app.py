from flask import Flask, render_template, request, redirect, url_for, session, jsonify, flash
from werkzeug.security import generate_password_hash, check_password_hash
import sqlite3
import os
from datetime import datetime, date
from functools import wraps

app = Flask(__name__)
app.secret_key = 'your-secret-key-change-this-in-production'

DB_PATH = 'expense_tracker.db'

# ─── Database Setup ────────────────────────────────────────────────────────────

def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    with get_db() as conn:
        conn.executescript('''
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                email TEXT UNIQUE NOT NULL,
                password TEXT NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );

            CREATE TABLE IF NOT EXISTS expenses (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                description TEXT NOT NULL,
                amount REAL NOT NULL,
                category TEXT NOT NULL,
                date TEXT NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (user_id) REFERENCES users(id)
            );
        ''')

init_db()

# ─── Auth Helper ───────────────────────────────────────────────────────────────

def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if 'user_id' not in session:
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return decorated

# ─── Routes ───────────────────────────────────────────────────────────────────

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        email = request.form.get('email', '').strip()
        password = request.form.get('password', '')
        confirm = request.form.get('confirm_password', '')

        if not email or not password:
            flash('Email and password are required.', 'error')
            return render_template('register.html')

        if len(password) < 6:
            flash('Password must be at least 6 characters long.', 'error')
            return render_template('register.html')

        if password != confirm:
            flash('Passwords do not match.', 'error')
            return render_template('register.html')

        hashed = generate_password_hash(password, method='pbkdf2:sha256')
        try:
            with get_db() as conn:
                conn.execute('INSERT INTO users (email, password) VALUES (?, ?)', (email, hashed))
            flash('Account created! Please sign in.', 'success')
            return redirect(url_for('login'))
        except sqlite3.IntegrityError:
            flash('Email already registered.', 'error')

    return render_template('register.html')

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        email = request.form.get('email', '').strip()
        password = request.form.get('password', '')

        with get_db() as conn:
            user = conn.execute('SELECT * FROM users WHERE email = ?', (email,)).fetchone()

        if user and check_password_hash(user['password'], password):
            session['user_id'] = user['id']
            session['user_email'] = user['email']
            return redirect(url_for('dashboard'))
        else:
            flash('Invalid email or password.', 'error')

    return render_template('login.html')

@app.route('/logout')
def logout():
    session.clear()
    return redirect(url_for('index'))

@app.route('/dashboard')
@login_required
def dashboard():
    user_id = session['user_id']
    with get_db() as conn:
        expenses = conn.execute(
            'SELECT * FROM expenses WHERE user_id = ? ORDER BY date DESC, created_at DESC',
            (user_id,)
        ).fetchall()

    total = sum(e['amount'] for e in expenses)
    return render_template('dashboard.html', expenses=expenses, total=total, email=session['user_email'])

@app.route('/add_expense', methods=['POST'])
@login_required
def add_expense():
    description = request.form.get('description', '').strip()
    amount = request.form.get('amount', '')
    category = request.form.get('category', '').strip()
    exp_date = request.form.get('date', str(date.today()))

    if not description or not amount or not category:
        flash('All fields are required.', 'error')
        return redirect(url_for('dashboard'))

    try:
        amount = float(amount)
        if amount <= 0:
            raise ValueError
    except ValueError:
        flash('Please enter a valid amount.', 'error')
        return redirect(url_for('dashboard'))

    with get_db() as conn:
        conn.execute(
            'INSERT INTO expenses (user_id, description, amount, category, date) VALUES (?, ?, ?, ?, ?)',
            (session['user_id'], description, amount, category, exp_date)
        )

    flash('Expense added successfully!', 'success')
    return redirect(url_for('dashboard'))

@app.route('/delete_expense/<int:expense_id>', methods=['POST'])
@login_required
def delete_expense(expense_id):
    with get_db() as conn:
        conn.execute(
            'DELETE FROM expenses WHERE id = ? AND user_id = ?',
            (expense_id, session['user_id'])
        )
    flash('Expense deleted.', 'success')
    return redirect(url_for('dashboard'))

@app.route('/api/chart_data')
@login_required
def chart_data():
    user_id = session['user_id']
    with get_db() as conn:
        rows = conn.execute(
            'SELECT category, SUM(amount) as total FROM expenses WHERE user_id = ? GROUP BY category',
            (user_id,)
        ).fetchall()

        monthly = conn.execute(
            """SELECT strftime('%Y-%m', date) as month, SUM(amount) as total
               FROM expenses WHERE user_id = ?
               GROUP BY month ORDER BY month DESC LIMIT 6""",
            (user_id,)
        ).fetchall()

    return jsonify({
        'categories': [{'category': r['category'], 'total': r['total']} for r in rows],
        'monthly': [{'month': r['month'], 'total': r['total']} for r in reversed(monthly)]
    })

if __name__ == '__main__':
    app.run(debug=True)
