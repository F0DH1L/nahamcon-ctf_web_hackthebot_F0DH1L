from flask import Flask
from app.config import Config

app = Flask(__name__)
app.secret_key = Config.SECRET_KEY


from app import create_app

app = create_app()

if __name__ == '__main__':
    app.run(debug=True, port=8000, threaded=True)
