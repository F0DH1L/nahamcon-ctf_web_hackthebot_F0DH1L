import sqlite3
import bcrypt
from app.config import Config

def get_db_connection():
    conn = sqlite3.connect(Config.DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    conn = get_db_connection()
    cursor = conn.cursor()

    # Create tables
    cursor.execute('''
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE NOT NULL,
        email TEXT UNIQUE NOT NULL,
        password TEXT NOT NULL,
        flag TEXT DEFAULT NULL
    )
    ''')

    cursor.execute('''
    CREATE TABLE IF NOT EXISTS reports (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        content TEXT NOT NULL,
        created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
        author TEXT NOT NULL,
        FOREIGN KEY (author) REFERENCES users (username)
    )
    ''')

    cursor.execute('''
    CREATE TABLE IF NOT EXISTS bot_sessions (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT NOT NULL,
        session_cookie TEXT NOT NULL,
        lifes INTEGER NOT NULL DEFAULT 2,
        created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
    )
    ''')

    # Create bot user if not exists
    cursor.execute("SELECT * FROM users WHERE username = ?", ('BOT',))
    bot_user = cursor.fetchone()
    if not bot_user:
        hashed_password = bcrypt.hashpw('bot_secure_password'.encode(), bcrypt.gensalt())
        cursor.execute(
            "INSERT INTO users (username, email, password) VALUES (?, ?, ?)",
            ('BOT', 'bot@gmail.com', hashed_password)
        )

    conn.commit()
    conn.close()
