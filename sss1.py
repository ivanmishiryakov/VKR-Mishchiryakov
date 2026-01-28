from app import app, db
from models import User

with app.app_context():
    admin = User.query.filter_by(username="admin").first()
    admin.set_password("123456+Zxc")
    db.session.commit()
    print("Пароль сброшен!")
