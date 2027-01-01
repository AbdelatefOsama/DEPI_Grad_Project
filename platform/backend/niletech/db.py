"""Database access for SQLite (before the RDS instance exists) and MySQL on RDS.

Queries are written once with "?" placeholders and the same SQL runs on both engines.
Each thread gets its own connection. Datetimes are naive UTC on both engines.
"""

import json
import os
import sqlite3
import threading
from contextlib import contextmanager
from datetime import datetime, timezone

MIGRATIONS_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "migrations")


def utcnow():
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _adapt_datetime(value):
    return value.isoformat(sep=" ")


def _convert_datetime(raw):
    text = raw.decode()
    try:
        return datetime.fromisoformat(text)
    except ValueError:
        return None


sqlite3.register_adapter(datetime, _adapt_datetime)
sqlite3.register_converter("DATETIME", _convert_datetime)


class DatabaseError(Exception):
    pass


class Database:
    def __init__(self, config):
        self.config = config
        self.engine = config.db_engine
        self._local = threading.local()
        self._password = None

    # ---------- connections ----------
    def _mysql_credentials(self, refresh=False):
        if self.config.db_secret_arn:
            if self._password is None or refresh:
                import boto3

                client = boto3.client("secretsmanager", region_name=self.config.region)
                secret = json.loads(client.get_secret_value(SecretId=self.config.db_secret_arn)["SecretString"])
                self._password = (secret.get("username") or self.config.db_user, secret["password"])
            return self._password
        return self.config.db_user, self.config.db_password

    def _connect(self):
        if self.engine == "sqlite":
            folder = os.path.dirname(self.config.sqlite_path)
            if folder:
                os.makedirs(folder, exist_ok=True)
            conn = sqlite3.connect(self.config.sqlite_path, detect_types=sqlite3.PARSE_DECLTYPES, timeout=15, isolation_level=None)
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA foreign_keys = ON")
            conn.execute("PRAGMA journal_mode = WAL")
            conn.execute("PRAGMA busy_timeout = 15000")
            return conn
        import pymysql

        tls = {}
        if self.config.db_tls:
            # Encrypted and verified: the server certificate must chain to the RDS CA bundle and match the host name.
            tls = {"ssl_ca": self.config.db_ca_bundle, "ssl_verify_cert": True, "ssl_verify_identity": True}

        def connect(refresh=False):
            user, password = self._mysql_credentials(refresh)
            return pymysql.connect(
                host=self.config.db_host, port=self.config.db_port, user=user, password=password,
                database=self.config.db_name, charset="utf8mb4", autocommit=True,
                cursorclass=pymysql.cursors.DictCursor, connect_timeout=10, **tls,
            )

        try:
            return connect()
        except pymysql.err.OperationalError as error:
            # 1045 = access denied: the RDS-managed secret was rotated since we cached it. Fetch it again once.
            if self.config.db_secret_arn and error.args and error.args[0] == 1045:
                return connect(refresh=True)
            raise

    def _conn(self):
        conn = getattr(self._local, "conn", None)
        if conn is not None and self.engine == "mysql":
            try:
                conn.ping(reconnect=True)
            except Exception:
                conn = None
        if conn is None:
            conn = self._connect()
            self._local.conn = conn
            self._local.depth = 0
        return conn

    def close(self):
        conn = getattr(self._local, "conn", None)
        if conn is not None:
            conn.close()
            self._local.conn = None

    # ---------- queries ----------
    def _sql(self, sql):
        # PyMySQL formats with %: escape literal percent signs first, then turn ? placeholders into %s.
        return sql.replace("%", "%%").replace("?", "%s") if self.engine == "mysql" else sql

    def execute(self, sql, params=()):
        conn = self._conn()
        try:
            if self.engine == "sqlite":
                cur = conn.execute(sql, tuple(params))
            else:
                cur = conn.cursor()
                cur.execute(self._sql(sql), tuple(params))
            return cur
        except Exception as error:  # surface driver errors with the statement for the logs
            raise DatabaseError(f"{error} -- {sql.strip()[:160]}") from error

    def query(self, sql, params=()):
        cur = self.execute(sql, params)
        rows = cur.fetchall()
        return [dict(row) for row in rows]

    def one(self, sql, params=()):
        rows = self.query(sql, params)
        return rows[0] if rows else None

    def scalar(self, sql, params=()):
        row = self.one(sql, params)
        return next(iter(row.values())) if row else None

    def insert(self, table, values):
        cols = list(values)
        sql = f"INSERT INTO {table} ({', '.join(cols)}) VALUES ({', '.join('?' for _ in cols)})"
        cur = self.execute(sql, [values[c] for c in cols])
        return cur.lastrowid

    def update(self, table, values, where, params=()):
        sets = ", ".join(f"{c} = ?" for c in values)
        return self.execute(f"UPDATE {table} SET {sets} WHERE {where}", [*values.values(), *params]).rowcount

    @contextmanager
    def transaction(self):
        conn = self._conn()
        depth = getattr(self._local, "depth", 0)
        if depth == 0:
            if self.engine == "sqlite":
                conn.execute("BEGIN IMMEDIATE")
            else:
                conn.begin()
        self._local.depth = depth + 1
        try:
            yield self
        except Exception:
            self._local.depth = depth
            if depth == 0:
                conn.rollback() if self.engine == "mysql" else conn.execute("ROLLBACK")
            raise
        else:
            self._local.depth = depth
            if depth == 0:
                conn.commit() if self.engine == "mysql" else conn.execute("COMMIT")

    # ---------- migrations ----------
    def migrate(self, log=print):
        self.execute(
            "CREATE TABLE IF NOT EXISTS SCHEMA_MIGRATION (version VARCHAR(64) PRIMARY KEY, applied_at DATETIME NOT NULL)"
            if self.engine == "sqlite" else
            "CREATE TABLE IF NOT EXISTS SCHEMA_MIGRATION (version VARCHAR(64) PRIMARY KEY, applied_at DATETIME(6) NOT NULL) ENGINE=InnoDB"
        )
        done = {row["version"] for row in self.query("SELECT version FROM SCHEMA_MIGRATION")}
        folder = os.path.join(MIGRATIONS_DIR, self.engine)
        applied = []
        for name in sorted(os.listdir(folder)):
            if not name.endswith(".sql") or name in done:
                continue
            with open(os.path.join(folder, name), encoding="utf-8") as handle:
                script = handle.read()
            for statement in _split_sql(script):
                self.execute(statement)
            self.insert("SCHEMA_MIGRATION", {"version": name, "applied_at": utcnow()})
            applied.append(name)
            log(f"applied migration {name}")
        return applied


def _split_sql(script):
    lines = [line for line in script.splitlines() if not line.strip().startswith("--")]
    return [part.strip() for part in "\n".join(lines).split(";") if part.strip()]


def to_json(value):
    return json.dumps(value, separators=(",", ":"), default=str)


def from_json(text, default=None):
    if not text:
        return default
    try:
        return json.loads(text)
    except (TypeError, ValueError):
        return default
