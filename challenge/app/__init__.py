from flask import Flask
from app.database import init_db
from app.routes import blueprints, not_found, forbidden, server_error  # Import error handlers
from app.config import Config  # Use class-based config

def create_app():
    app = Flask(__name__)
    
    # Load config
    app.config.from_object(Config)  # Ensure config.py has a `Config` class with `SECRET_KEY`
    
    # Initialize database
    init_db()

    # Register blueprints
    app.register_blueprint(blueprints)

    # Register error handlers
    app.register_error_handler(404, not_found)
    app.register_error_handler(403, forbidden)
    app.register_error_handler(500, server_error)

    @app.after_request
    def add_security_headers(response):
        csp_policy = (
            "script-src 'unsafe-inline'; " 
            "frame-src 'none'; " 
            "frame-ancestors 'none'; " 
            "object-src 'none'; " 
            "base-uri 'none';"
            "connect-src 'none'; "  # Block external AJAX/fetch
            "media-src 'none'; "    # Restrict audio/video to your domain
            "font-src 'none';"      # Block font files
            "worker-src 'none';"    # Block web workers
        )
        response.headers['Content-Security-Policy'] = csp_policy
        response.headers['X-Frame-Options'] = 'DENY'
        response.headers['X-Content-Type-Options'] = 'nosniff'
        return response

    return app
