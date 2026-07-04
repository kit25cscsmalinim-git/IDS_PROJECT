from database import app, db, User

from werkzeug.security import generate_password_hash

with app.app_context():

    user = User.query.filter_by(username="admin").first()

    if user:

        print("Admin already exists!")

    else:

        admin = User(

            username="admin",

            password=generate_password_hash("admin123")

        )

        db.session.add(admin)

        db.session.commit()

        print("Admin Created Successfully!")