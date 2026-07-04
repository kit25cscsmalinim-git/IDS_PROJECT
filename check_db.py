from database import app, User, ScanHistory

with app.app_context():

    print("Users")

    print("-"*30)

    users = User.query.all()

    for u in users:

        print(u.id, u.username)

    print()

    print("History")

    print("-"*30)

    scans = ScanHistory.query.all()

    print(scans)