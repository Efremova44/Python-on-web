import os
import sqlite3
from pathlib import Path
from flask import Flask, render_template, request, redirect, url_for, session, flash, g
from werkzeug.security import generate_password_hash, check_password_hash
import secrets

app = Flask(__name__)
app.config['SECRET_KEY'] = os.environ.get('SECRET_KEY') or secrets.token_hex(32)
DB = Path(os.environ.get('DATABASE_PATH', Path(__file__).with_name('shop.db')))


def get_db():
    if 'db' not in g:
        g.db = sqlite3.connect(DB)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(error):
    db = g.pop('db', None)
    if db is not None:
        db.close()


def init_db():
    db = get_db()
    db.executescript('''
    CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL, password_hash TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS products (id INTEGER PRIMARY KEY, name TEXT NOT NULL, category TEXT NOT NULL, description TEXT NOT NULL, price INTEGER NOT NULL, icon TEXT NOT NULL);
    ''')
    db.executemany('INSERT OR IGNORE INTO products VALUES (?, ?, ?, ?, ?, ?)', [
        (1, 'AMD Ryzen 5 7600', 'Процессоры', '6 ядер, 12 потоков, сокет AM5', 18990, 'CPU'),
        (2, 'GeForce RTX 4060', 'Видеокарты', '8 ГБ GDDR6, поддержка DLSS', 32990, 'GPU'),
        (3, 'Kingston Fury 32 ГБ', 'Память', 'DDR5, комплект 2 × 16 ГБ', 9990, 'RAM'),
        (4, 'Samsung 990 PRO 1 ТБ', 'Накопители', 'SSD NVMe, PCIe 4.0', 10990, 'SSD'),
        (5, 'MSI PRO B650M-A', 'Материнские платы', 'AM5, DDR5, Micro-ATX', 15990, 'MB'),
        (6, 'Corsair RM750e', 'Блоки питания', '750 Вт, 80 PLUS Gold', 11990, 'PSU'),
    ])
    db.commit()


@app.before_request
def protect_forms():
    if 'csrf' not in session:
        session['csrf'] = secrets.token_hex(32)
    if request.method == 'POST' and not secrets.compare_digest(session['csrf'], request.form.get('csrf', '')):
        return 'Недействительный запрос', 400


@app.route('/')
def index():
    category = request.args.get('category', '')
    q = request.args.get('q', '').strip()
    db = get_db()
    products = db.execute('SELECT * FROM products WHERE (? = \'\' OR category = ?) AND (name LIKE ? OR description LIKE ?) ORDER BY id', (category, category, '%'+q+'%', '%'+q+'%')).fetchall()
    categories = db.execute('SELECT DISTINCT category FROM products ORDER BY category').fetchall()
    return render_template('index.html', products=products, categories=categories, category=category, q=q)


@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        username = request.form.get('username', '').strip().lower()
        password = request.form.get('password', '')
        if not 3 <= len(username) <= 40 or not 8 <= len(password) <= 128:
            flash('Логин: 3–40 символов. Пароль: 8–128 символов.')
        else:
            db = get_db()
            try:
                db.execute('INSERT INTO users (username, password_hash) VALUES (?, ?)', (username, generate_password_hash(password)))
                db.commit()
            except sqlite3.IntegrityError:
                db.rollback()
                flash('Пользователь с таким логином уже существует.')
            else:
                flash('Регистрация успешна. Войдите в аккаунт.')
                return redirect(url_for('login'))
    return render_template('auth.html', mode='register')


@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form.get('username', '').strip().lower()
        user = get_db().execute('SELECT * FROM users WHERE username = ?', (username,)).fetchone()
        if user and check_password_hash(user['password_hash'], request.form.get('password', '')):
            session.clear()
            session['user_id'] = user['id']
            session['username'] = user['username']
            return redirect(url_for('account'))
        flash('Неверный логин или пароль.')
    return render_template('auth.html', mode='login')


@app.post('/logout')
def logout():
    session.clear()
    return redirect(url_for('index'))


@app.route('/account')
def account():
    if not session.get('user_id'):
        return redirect(url_for('login'))
    return render_template('account.html')


with app.app_context():
    init_db()

if __name__ == '__main__':
    app.run()
