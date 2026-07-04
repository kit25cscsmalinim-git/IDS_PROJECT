from flask import Flask
from flask_sqlalchemy import SQLAlchemy

# --------------------------------------
# Flask App Configuration
# --------------------------------------

app = Flask(__name__)

app.config["SQLALCHEMY_DATABASE_URI"] = "sqlite:///database.db"
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False
app.config["SECRET_KEY"] = "AI_IDS_SECRET_KEY"

db = SQLAlchemy(app)

# --------------------------------------
# User Table
# --------------------------------------

class User(db.Model):
    __tablename__ = "users"

    id = db.Column(db.Integer, primary_key=True)

    username = db.Column(
        db.String(50),
        unique=True,
        nullable=False
    )

    password = db.Column(
        db.String(255),
        nullable=False
    )

    def __repr__(self):
        return f"<User {self.username}>"


# --------------------------------------
# Scan History Table
# --------------------------------------

class ScanHistory(db.Model):
    __tablename__ = "scan_history"

    id = db.Column(db.Integer, primary_key=True)

    filename = db.Column(
        db.String(200),
        nullable=False
    )

    total_packets = db.Column(
        db.Integer,
        nullable=False
    )

    normal_packets = db.Column(
        db.Integer,
        nullable=False
    )

    attack_packets = db.Column(
        db.Integer,
        nullable=False
    )

    attack_percentage = db.Column(
        db.Float,
        nullable=False
    )

    risk = db.Column(
        db.String(20),
        nullable=False
    )

    upload_date = db.Column(
        db.String(50),
        nullable=False
    )

    def __repr__(self):
        return f"<Scan {self.filename}>"


# --------------------------------------
# Create Database Tables
# --------------------------------------

with app.app_context():
    db.create_all()


# --------------------------------------
# Run Directly
# --------------------------------------

if __name__ == "__main__":
    print("=" * 50)
    print("AI Intrusion Detection System")
    print("=" * 50)
    print("Database Created Successfully!")
    print("Tables Created:")
    print("✔ users")
    print("✔ scan_history")
    print("=" * 50)