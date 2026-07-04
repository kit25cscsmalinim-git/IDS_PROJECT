from flask import (
    render_template,
    request,
    redirect,
    url_for,
    flash,
    session,
    send_file
)

import os

from werkzeug.security import check_password_hash

from database import (
    app,
    db,
    User,
    ScanHistory
)

from predictor import predict_dataset

from report_generator import generate_report

from export_generator import (
    export_csv,
    export_excel
)

# -------------------------------------------------------
# Configuration
# -------------------------------------------------------

UPLOAD_FOLDER = "uploads"

app.config["UPLOAD_FOLDER"] = UPLOAD_FOLDER

os.makedirs(UPLOAD_FOLDER, exist_ok=True)

app.secret_key = "AI_IDS_SECRET_KEY"
# -------------------------------------------------------
# Home
# -------------------------------------------------------

@app.route("/")
def home():
    return redirect(url_for("login"))


# -------------------------------------------------------
# Login
# -------------------------------------------------------

@app.route("/login", methods=["GET", "POST"])
def login():

    if request.method == "POST":

        username = request.form["username"]
        password = request.form["password"]

        user = User.query.filter_by(
            username=username
        ).first()

        if user and check_password_hash(
            user.password,
            password
        ):

            session["user"] = username

            flash(
                f"Welcome {username}!",
                "success"
            )

            return redirect(
                url_for("dashboard")
            )

        flash(
            "Invalid Username or Password",
            "danger"
        )

    return render_template("login.html")


# -------------------------------------------------------
# Dashboard
# -------------------------------------------------------

@app.route("/dashboard")
def dashboard():

    if "user" not in session:
        return redirect(url_for("login"))

    return render_template(

        "dashboard.html",

        username=session["user"],

        total=0,

        normal=0,

        attack=0,

        dos=0,

        probe=0,

        r2l=0,

        u2r=0,

        top_attack="None",

        attack_percentage=0,

        risk="LOW",

        confidence=0,

        recommendation="No scan has been performed yet.",

        top_features=[]
    )
# -------------------------------------------------------
# Analyze Dataset
# -------------------------------------------------------

@app.route("/analyze", methods=["POST"])
def analyze():

    if "user" not in session:
        return redirect(url_for("login"))

    # -----------------------------
    # Check uploaded file
    # -----------------------------

    if "file" not in request.files:

        flash("Please choose a dataset.", "warning")

        return redirect(url_for("dashboard"))

    file = request.files["file"]

    if file.filename == "":

        flash("No file selected.", "warning")

        return redirect(url_for("dashboard"))

    # -----------------------------
    # Save uploaded file
    # -----------------------------

    filepath = os.path.join(
        app.config["UPLOAD_FOLDER"],
        file.filename
    )

    file.save(filepath)

    # -----------------------------
    # AI Prediction
    # -----------------------------

    print("========== STEP 1 ==========")

    result = predict_dataset(filepath)

    print("========== STEP 2 ==========")

    scan = ScanHistory(
        filename=file.filename,
        total_packets=result["total"],
        normal_packets=result["normal"],
        attack_packets=result["attack"],
        attack_percentage=result["attack_percentage"],
        risk=result["risk"],
        upload_date=result["date"]
    )

    print("========== STEP 3 ==========")
    db.session.add(scan)
    db.session.commit()

    print("========== STEP 4 ==========")

    # -----------------------------
    # Display Dashboard
    # -----------------------------

    return render_template(
        "dashboard.html",
        username=session["user"],
        total=result["total"],
        normal=result["normal"],
        attack=result["attack"],
        dos=result["dos"],
        probe=result["probe"],
        r2l=result["r2l"],
        u2r=result["u2r"],
        top_attack=result["top_attack"],
        attack_percentage=result["attack_percentage"],
        risk=result["risk"],
        confidence=result["confidence"],
        recommendation=result["recommendation"],
        top_features=result["top_features"]
    )
# -------------------------------------------------------
# Download Security Report
# -------------------------------------------------------

@app.route("/download_report")
def download_report():

    if "user" not in session:
        return redirect(url_for("login"))

    return send_file(
        "Security_Report.pdf",
        as_attachment=True
    )
# -------------------------------------------------------
# Scan History
# -------------------------------------------------------

@app.route("/history")
def history():

    if "user" not in session:
        return redirect(url_for("login"))

    scans = ScanHistory.query.order_by(
        ScanHistory.id.desc()
    ).all()

    return render_template(
        "history.html",
        scans=scans
    )
# -------------------------------------------------------
# Analytics
# -------------------------------------------------------

@app.route("/analytics")
def analytics():

    if "user" not in session:
        return redirect(url_for("login"))

    scans = ScanHistory.query.order_by(
        ScanHistory.id.desc()
    ).all()

    total_scans = len(scans)

    total_packets = sum(
        scan.total_packets for scan in scans
    )

    total_attacks = sum(
        scan.attack_packets for scan in scans
    )

    average_attack = round(
        sum(scan.attack_percentage for scan in scans) / total_scans,
        2
    ) if total_scans else 0

    return render_template(
        "analytics.html",
        scans=scans,
        total_scans=total_scans,
        total_packets=total_packets,
        total_attacks=total_attacks,
        average_attack=average_attack
    )
# -------------------------------------------------------
# Export CSV
# -------------------------------------------------------

@app.route("/export_csv")
def export_csv_file():

    if "user" not in session:
        return redirect(url_for("login"))

    scans = ScanHistory.query.all()

    filename = export_csv(scans)

    return send_file(
        filename,
        as_attachment=True
    )
# -------------------------------------------------------
# Export Excel
# -------------------------------------------------------

@app.route("/export_excel")
def export_excel_file():

    if "user" not in session:
        return redirect(url_for("login"))

    scans = ScanHistory.query.all()

    filename = export_excel(scans)

    return send_file(
        filename,
        as_attachment=True
    )
# -------------------------------------------------------
# View Scan
# -------------------------------------------------------

@app.route("/scan/<int:scan_id>")
def view_scan(scan_id):

    if "user" not in session:
        return redirect(url_for("login"))

    scan = ScanHistory.query.get_or_404(scan_id)

    return render_template(
        "view_scan.html",
        scan=scan
    )
# -------------------------------------------------------
# Delete Scan
# -------------------------------------------------------

@app.route("/delete_scan/<int:scan_id>")
def delete_scan(scan_id):

    if "user" not in session:
        return redirect(url_for("login"))

    scan = ScanHistory.query.get_or_404(scan_id)

    db.session.delete(scan)

    db.session.commit()

    flash("Scan deleted successfully.", "success")

    return redirect(url_for("history"))
@app.route("/system_status")
def system_status():

    import psutil

    return {
        "cpu": psutil.cpu_percent(),
        "ram": psutil.virtual_memory().percent,
        "disk": psutil.disk_usage("/").percent
    }
@app.route("/settings")
def settings():

    if "user" not in session:
        return redirect(url_for("login"))

    import platform
    import flask

    return render_template(

        "settings.html",

        username=session["user"],

        python_version=platform.python_version(),

        flask_version=flask.__version__,

        os_name=platform.system()

    )
from werkzeug.security import generate_password_hash
@app.route("/change_password", methods=["POST"])
def change_password():

    if "user" not in session:
        return redirect(url_for("login"))

    current = request.form["current_password"]

    new = request.form["new_password"]

    user = User.query.filter_by(
        username=session["user"]
    ).first()

    if not check_password_hash(user.password, current):

        flash(
            "Current password is incorrect.",
            "danger"
        )

        return redirect(url_for("settings"))

    user.password = generate_password_hash(new)

    db.session.commit()

    flash(
        "Password updated successfully!",
        "success"
    )

    return redirect(url_for("settings"))
# -------------------------------------------------------
# Logout
# -------------------------------------------------------

@app.route("/logout")
def logout():

    session.pop("user", None)

    flash("Logged out successfully.", "success")

    return redirect(url_for("login"))
# -------------------------------------------------------

if __name__ == "__main__":

    app.run(debug=True)