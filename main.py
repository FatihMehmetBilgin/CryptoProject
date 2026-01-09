from database.db import Database
from ui.app_tk import SecureMailTkApp


def main() -> None:
    db = Database()
    db.init_schema()

    app = SecureMailTkApp(db=db)
    app.run()


if __name__ == "__main__":
    main()
