from flask import Flask, request, render_template, redirect, url_for, session
from markupsafe import escape
import sqlite3
from werkzeug.security import generate_password_hash, check_password_hash
import re
from datetime import timedelta
import os

app = Flask(__name__)
app.secret_key = 'your-very-secure-random-secret-key'
app.permanent_session_lifetime = timedelta(minutes=30)

DB = 'secureapp.db'

# Initialize database
def init_db():
    if not os.path.exists(DB):
        with sqlite3.connect(DB) as conn:
            c = conn.cursor()
            c.execute('''
                CREATE TABLE users (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT UNIQUE NOT NULL,
                    password TEXT NOT NULL
                )
            ''')
            conn.commit()

# Username & password validation
def valid_username(username):
    return re.fullmatch(r'\w{3,30}', username) is not None

def valid_password(password):
    return len(password) >= 8 and re.search(r'[A-Za-z]', password) and re.search(r'\d', password)

# Routes
@app.route('/')
def home():
    if 'username' in session:
        user = escape(session['username'])
        return render_template('home.html', username=user)
    return redirect(url_for('login'))

@app.route('/signup', methods=['GET', 'POST'])
def signup():
    error = ''
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')

        if not valid_username(username):
            error = 'Invalid username. Use 3-30 letters, numbers, or underscore only.'
        elif not valid_password(password):
            error = 'Password must be at least 8 characters long and include letters and numbers.'
        else:
            hashed = generate_password_hash(password)
            try:
                with sqlite3.connect(DB) as conn:
                    c = conn.cursor()
                    c.execute('INSERT INTO users (username, password) VALUES (?, ?)', (username, hashed))
                    conn.commit()
                return redirect(url_for('login'))
            except sqlite3.IntegrityError:
                error = 'Username already taken.'
    return render_template('signup.html', error=error)

@app.route('/login', methods=['GET', 'POST'])
def login():
    error = ''
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')

        if not valid_username(username) or not password:
            error = 'Invalid credentials.'
        else:
            with sqlite3.connect(DB) as conn:
                c = conn.cursor()
                c.execute('SELECT password FROM users WHERE username = ?', (username,))
                row = c.fetchone()
                if row and check_password_hash(row[0], password):
                    session.permanent = True
                    session['username'] = username
                    return redirect(url_for('home'))
                else:
                    error = 'Invalid username or password.'
    return render_template('login.html', error=error)

@app.route('/logout')
def logout():
    session.pop('username', None)
    return redirect(url_for('login'))

if __name__ == '__main__':
    init_db()
    app.run(debug=True, ssl_context='adhoc')

    