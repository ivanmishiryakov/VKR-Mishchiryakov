from app import app, db
from models import User

with app.app_context():
    admin = User.query.filter_by(username="admin").first()
    print("Зашифрованный секрет:", admin.two_factor_secret_enc)
    print("Расшифрованный секрет:", admin.two_factor_secret)
