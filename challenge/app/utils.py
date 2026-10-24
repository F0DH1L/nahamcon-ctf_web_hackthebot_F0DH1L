import secrets
import string
import hmac
import sqlite3
import hmac
from bleach import clean
from app.config import Config
 


def generate_csrf_token():
    alphabet = string.ascii_lowercase + string.digits
    return ''.join(secrets.choice(alphabet) for _ in range(24))

def validate_csrf_token(submitted_token, valid_token):
    if not hmac.compare_digest(valid_token, submitted_token):
        print(valid_token)
        print(submitted_token)
    return hmac.compare_digest(valid_token, submitted_token)

def get_db_connection():
    conn = sqlite3.connect(Config.DB_PATH)
    conn.row_factory = sqlite3.Row  
    return conn

def sanitize_attributes(tag, attr, value):
    if tag in Config.REPORT_ALLOWED_TAGS:
        if attr in Config.BLACKLISTED_ATTRIBUTES:
            print(attr)
            return False
        else:
            return True
    else:
        return False

def sanitize_search(content):
    for word in Config.BLACKLISTED_KEYWORDS:
        if word in content:
            print(word)
            return '', False
    # For search, only allow style and basic tags, and NO attributes (attributes={})
    # This prevents any form injection, autofocus, or event handlers on the dashboard.
    sanitized_content = clean(content, tags=Config.SEARCH_ALLOWED_TAGS, attributes={})
    return sanitized_content, content.replace('\r', '') == sanitized_content.replace('\r', '')

def sanitize_report(content):
    for word in Config.BLACKLISTED_KEYWORDS:
        if word in content:
            print(word)
            return '', False
    sanitized_content = clean(content, tags=Config.REPORT_ALLOWED_TAGS, attributes=sanitize_attributes)
    return sanitized_content, content.replace('\r', '') == sanitized_content.replace('\r', '')

def sanitize_html(content):
    return sanitize_report(content)