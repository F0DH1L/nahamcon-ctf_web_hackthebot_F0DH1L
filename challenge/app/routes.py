from flask import current_app, render_template
from urllib.parse import urlparse
from flask import request, redirect, url_for, session, Blueprint
import time
from playwright.sync_api import sync_playwright
import bcrypt
from app.config import Config
from app.utils import generate_csrf_token, validate_csrf_token, get_db_connection, sanitize_search, sanitize_report, sanitize_html

SESSION_COOKIE_NAME = Config.SESSION_COOKIE_NAME
SESSION_COOKIE_SECURE = Config.SESSION_COOKIE_SECURE
FLAG = Config.FLAG

blueprints = Blueprint('hackerone', __name__)

@blueprints.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        username = request.form.get('username', '')
        password = request.form.get('password', '')
        email = request.form.get('email', '')
        if not username or not password or not email:
            return render_template('register.html', error="All fields are required!")
        
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute("SELECT id FROM users WHERE username = ?", (username,))
        existing_user = cursor.fetchone()
        if existing_user:
            conn.close()
            return render_template('register.html', error="Username already exists!")
        cursor.execute("SELECT id FROM users WHERE email = ?", (email,))
        existing_email = cursor.fetchone()
        if existing_email:
            conn.close()
            return render_template('register.html', error="Email already in use!")
        hashed_password = bcrypt.hashpw(password.encode(), bcrypt.gensalt())
        cursor.execute(
            "INSERT INTO users (username, email, password) VALUES (?, ?, ?)",
            (username, email, hashed_password)
        )
        conn.commit()
        conn.close()
        session['user'] = username
        session['csrf_token'] = generate_csrf_token()
        session.modified = True
        return redirect(url_for('hackerone.dashboard'))
    return render_template('register.html')

@blueprints.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form.get('username', '')
        password = request.form.get('password', '')
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM users WHERE username = ?", (username,))
        user = cursor.fetchone()
        conn.close()
        if not user:
            return render_template('login.html', error="Invalid username or password")
        stored_password = user['password']
        is_valid = bcrypt.checkpw(password.encode(), stored_password)
        if not is_valid:
            return render_template('login.html', error="Invalid username or password")
        session['user'] = username
        session['csrf_token'] = generate_csrf_token()
        session.modified = True         
        return redirect(url_for('hackerone.dashboard'))
    
    return render_template('login.html')

@blueprints.route('/logout')
def logout():
    session.pop('user', None)
    session.pop('csrf_token', None)
    session.modified = True
    return redirect(url_for('hackerone.login'))

@blueprints.route('/')
def dashboard():
    if 'user' not in session:
        return redirect(url_for('hackerone.login'))
    
    if 'csrf_token' not in session:
        session['csrf_token'] = generate_csrf_token()
        session.modified = True 
    search = request.args.get('search', '')
    search, is_valid = sanitize_search(search)
    if not is_valid:
        return render_template('error.html', 
                              error_title="Invalid Search Query", 
                              error_message="Search query contains potentially unsafe content", 
                              error_code=403), 403
    username = session['user']
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM users WHERE username = ?", (username,))
    user = cursor.fetchone()
    conn.close()
    if not user:
        session.pop('user', None)
        return redirect(url_for('hackerone.login'))
    
    email = user['email']
    flag = user['flag']
    
    return render_template('dashboard.html', 
                          username=username, 
                          email=email, 
                          search=search, 
                          csrf_token=session['csrf_token'], 
                          flag=flag)
    
@blueprints.route('/report/', methods=['GET', 'POST'])
def report():
    if 'user' not in session:
        return redirect(url_for('hackerone.login'))
    if request.method == 'POST':
        url = request.form.get('url', '')
        valid_token = session.get('csrf_token')
        submitted_token = request.form.get('csrf_token', '')
        if not valid_token or not validate_csrf_token(submitted_token, valid_token):
            return render_template('error.html', 
                                  error_title="CSRF Error", 
                                  error_message="Invalid CSRF token", 
                                  error_code=403), 403
        try:
            last_report_time = session.get('last_report_time', 0)
            current_time = time.time()
            if current_time - last_report_time < 5:
                return render_template('report.html', error="You're doing that too fast. Please wait a bit.", 
                                      csrf_token=session['csrf_token'])
            session['last_report_time'] = current_time
            base_domain = urlparse(url_for('hackerone.report', _external=True)).netloc
            reported_domain = urlparse(url).netloc
            if reported_domain != base_domain:
                return render_template('report.html', error="Invalid URL - Domain does not match", 
                                      csrf_token=session['csrf_token'])
            
            sanitized_url, is_valid = sanitize_search(url)
            if not is_valid:
                return render_template('report.html', error="Invalid URL - Contains potentially unsafe content", 
                                      csrf_token=session['csrf_token'])
                
            with sync_playwright() as p:
                import glob
                chrome_paths = glob.glob('/ms-playwright/chromium_headless_shell-*/chrome-headless-shell-linux64/chrome-headless-shell')
                launch_kwargs = {"headless": True}
                if chrome_paths:
                    launch_kwargs["executable_path"] = chrome_paths[0]
                browser = p.chromium.launch(**launch_kwargs)
                context = browser.new_context()
                username = session['user']

                conn = get_db_connection()
                cursor = conn.cursor()
                cursor.execute("SELECT * FROM bot_sessions WHERE username = ?", (username,))
                bot_session = cursor.fetchone()
                
                if bot_session and bot_session['lifes'] > 1:
                    cursor.execute(
                        "UPDATE bot_sessions SET lifes = lifes - 1 WHERE username = ?", 
                        (username,)
                    )
                    conn.commit()
                    cookie = {
                        'name': SESSION_COOKIE_NAME,
                        'value': bot_session['session_cookie'],
                        'domain': url_for('hackerone.dashboard', _external=True).split('//')[1].split(':')[0],
                        'path': '/',
                        'httpOnly': True,
                        'secure': SESSION_COOKIE_SECURE,
                        'sameSite': 'Lax'
                    }
                    
                    context.add_cookies([cookie])
                else:
                    cursor.execute("SELECT * FROM users WHERE username = ?", ('BOT',))
                    bot_user = cursor.fetchone()
                    
                    if not bot_user:
                        conn.close()
                        return render_template('report.html', error="Bot user not found in database", 
                                              csrf_token=session['csrf_token'])
                    
                    is_valid = bcrypt.checkpw('bot_secure_password'.encode(), bot_user['password'])
                    if not is_valid:
                        conn.close()
                        return render_template('report.html', error="Invalid bot credentials", 
                                              csrf_token=session['csrf_token'])

                    bot_session_data = {}
                    bot_session_data['user'] = 'BOT'
                    bot_session_data['csrf_token'] = generate_csrf_token()
                    session_cookie_value = current_app.session_interface.get_signing_serializer(current_app).dumps(dict(bot_session_data))
                    cookie = {
                        'name': SESSION_COOKIE_NAME,
                        'value': session_cookie_value,
                        'domain': url_for('hackerone.dashboard', _external=True).split('//')[1].split(':')[0],
                        'path': '/',
                        'httpOnly': True,
                        'secure': SESSION_COOKIE_SECURE,
                        'sameSite': 'Lax'
                    }
                    context.add_cookies([cookie])
                    if bot_session:
                        cursor.execute(
                            "UPDATE bot_sessions SET session_cookie = ?, lifes = 10, created_at = CURRENT_TIMESTAMP WHERE username = ?",
                            (session_cookie_value, username))
                    else:
                        cursor.execute(
                            "INSERT INTO bot_sessions (username, session_cookie, lifes) VALUES (?, ?, 10)",
                            (username, session_cookie_value))
                    conn.commit()
                conn.close()
                page = context.new_page()
                page.goto(sanitized_url, wait_until="domcontentloaded")
                print(f"Bot successfully visited {sanitized_url}")
                page.wait_for_timeout(5000)
                browser.close()
            return render_template('report.html', message=f"Bot successfully visited {sanitized_url}", 
                                  csrf_token=session['csrf_token'])
        except Exception as e:
            print(f"Error: {str(e)}")
            return render_template('report.html', error=f"Error processing your request: {str(e)}", 
                                  csrf_token=session['csrf_token'])
    return render_template('report.html', csrf_token=session.get('csrf_token'))

@blueprints.route('/set_flag', methods=['POST'])
def set_flag():
    if 'user' not in session:
        return redirect(url_for('hackerone.login'))
    if session['user'] != 'BOT':
        return render_template('error.html', 
                              error_title="Unauthorized", 
                              error_message="You are not authorized to perform this action", 
                              error_code=403), 403
    
    valid_token = session.get('csrf_token')
    submitted_token = request.form.get('csrf_token', '')
    if not valid_token or not validate_csrf_token(submitted_token, valid_token):
        return render_template('error.html', 
                              error_title="CSRF Error", 
                              error_message="Invalid CSRF token", 
                              error_code=403), 403
    
    conn = get_db_connection()
    try:
        cursor = conn.cursor()
        cursor.execute(
            "SELECT username FROM bot_sessions WHERE session_cookie = ?",
            (request.cookies.get('session', ''),)
        )
        result = cursor.fetchone()
        if not result:
            return render_template('error.html', 
                                  error_title="Invalid Session", 
                                  error_message="No valid session found", 
                                  error_code=403), 403
        
        username = result['username']
        cursor.execute(
            "UPDATE users SET flag = ? WHERE username = ?",
            (FLAG, username)
        )
        conn.commit()
    except Exception as e:
        conn.rollback()
        return render_template('error.html', 
                              error_title="Database Error", 
                              error_message=f"Error: {str(e)}", 
                              error_code=500), 500
    finally:
        conn.close()
    return redirect(url_for('hackerone.dashboard'))

@blueprints.route('/submit_search', methods=['POST'])
def submit_search():
    if 'user' not in session:
        return redirect(url_for('hackerone.login'))
    
    valid_token = session.get('csrf_token')
    submitted_token = request.form.get('csrf_token', '')
    if not valid_token or not validate_csrf_token(submitted_token, valid_token):
        return render_template('error.html', 
                              error_title="CSRF Error", 
                              error_message="Invalid CSRF token", 
                              error_code=403), 403
    
    search = request.form.get('search', '')
    return redirect(url_for('hackerone.dashboard', search=search))

@blueprints.route('/submit_report', methods=['GET', 'POST'])
def submit_report():
    if 'user' not in session:
        return redirect(url_for('hackerone.login'))
    
    if request.method == 'POST':
        content = request.form.get('content', '')
        if not content:
            return render_template('submit_report.html', error="Report content cannot be empty", 
                                  csrf_token=session['csrf_token'])
        
        content, is_valid = sanitize_report(content)
        if not is_valid:
            return render_template('submit_report.html', error="Invalid content - potentially unsafe HTML detected", 
                                  csrf_token=session['csrf_token'])
        
        username = session['user']
        valid_token = session.get('csrf_token')
        submitted_token = request.form.get('csrf_token', '')
        if not valid_token or not validate_csrf_token(submitted_token, valid_token):
            return render_template('error.html', 
                                  error_title="CSRF Error", 
                                  error_message="Invalid CSRF token", 
                                  error_code=403), 403
        
        conn = get_db_connection()
        try:
            cursor = conn.cursor()
            cursor.execute(
                "INSERT INTO reports (content, author) VALUES (?, ?)",
                (content, username))
            report_id = cursor.lastrowid
            conn.commit()
            return render_template('submit_report.html', 
                                  message=f"Report created successfully! <a href='/report/{report_id}'>View your report</a>", 
                                  csrf_token=session['csrf_token'])
        except Exception as e:
            return render_template('submit_report.html', error=f"Database error: {str(e)}", 
                                  csrf_token=session['csrf_token'])
        finally:
            conn.close()
    
    return render_template('submit_report.html', csrf_token=session.get('csrf_token'))

@blueprints.route('/report/<int:report_id>')
def view_report(report_id):
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM reports WHERE id = ?", (report_id,))
    report = cursor.fetchone()
    conn.close()
    
    if not report:
        return render_template('error.html', 
                              error_title="Not Found", 
                              error_message="The requested report does not exist", 
                              error_code=404), 404
    
    return render_template('view_report.html', 
                          report_content=report['content'], 
                          report_author=report['author'])

# Custom error handlers
@blueprints.errorhandler(404)
def not_found(e):
    return render_template('error.html', 
                          error_title="Page Not Found", 
                          error_message="The requested page does not exist", 
                          error_code=404), 404

@blueprints.errorhandler(403)
def forbidden(e):
    return render_template('error.html', 
                          error_title="Forbidden", 
                          error_message="You don't have permission to access this resource", 
                          error_code=403), 403

@blueprints.errorhandler(500)
def server_error(e):
    return render_template('error.html', 
                          error_title="Server Error", 
                          error_message="An unexpected error occurred", 
                          error_code=500), 500