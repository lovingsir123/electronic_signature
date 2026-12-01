"""SQLite access: per-request connection via flask.g, teardown, and init-db CLI."""

import os
import sqlite3

import click
from flask import current_app, g


def get_db_path(app=None) -> str:
    """Return the configured database file path."""
    return (app or current_app).config["DATABASE"]


def get_db() -> sqlite3.Connection:
    """Return a per-request sqlite3 connection, creating it on first use."""
    if "db" not in g:
        g.db = sqlite3.connect(
            current_app.config["DATABASE"],
            detect_types=sqlite3.PARSE_DECLTYPES,
        )
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db


def close_db(_exc=None) -> None:
    """Close the per-request database connection, if open."""
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db(app) -> None:
    """Create the SQLite database file and instance directories (schema arrives later)."""
    os.makedirs(os.path.dirname(app.config["DATABASE"]), exist_ok=True)
    if not os.path.exists(app.config["DATABASE"]):
        sqlite3.connect(app.config["DATABASE"]).close()


def init_db_command() -> None:
    """Create the SQLite database file and apply the users/files schema."""
    init_db(current_app)
    from app import models

    conn = sqlite3.connect(get_db_path())
    try:
        conn.execute("PRAGMA foreign_keys = ON")
        models.create_tables(conn)
        conn.commit()
    finally:
        conn.close()
    click.echo("Database initialized.")


def register(app) -> None:
    """Register teardown and the `flask init-db` CLI command on the app."""
    app.teardown_appcontext(close_db)
    app.cli.command("init-db")(init_db_command)

    # Ensure instance directories exist for runtime data.
    os.makedirs(os.path.dirname(app.config["DATABASE"]), exist_ok=True)
    os.makedirs(app.config["UPLOAD_FOLDER"], exist_ok=True)
    # shared blobs directory is created on demand by app.sharing.approve

