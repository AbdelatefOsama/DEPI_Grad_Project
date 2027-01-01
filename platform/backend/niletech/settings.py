"""Platform settings kept in the database. Response settings that live in AWS
(threshold, automatic isolation, alert recipients) are read from and written to AWS
directly by services/response_config.py, so the platform never disagrees with AWS."""

from .db import from_json, to_json, utcnow

DEFAULTS = {
    "idle_minutes": 30,
    "default_threshold": 7.0,  # used for incident creation when the EventBridge rule can't be read
}

ALLOWED_IDLE = (15, 30, 60)


class Settings:
    def __init__(self, db):
        self.db = db

    def all(self):
        values = dict(DEFAULTS)
        for row in self.db.query("SELECT setting_key, setting_value FROM PLATFORM_SETTING"):
            values[row["setting_key"]] = from_json(row["setting_value"], DEFAULTS.get(row["setting_key"]))
        return values

    def get(self, key):
        row = self.db.one("SELECT setting_value FROM PLATFORM_SETTING WHERE setting_key = ?", (key,))
        return from_json(row["setting_value"], DEFAULTS.get(key)) if row else DEFAULTS.get(key)

    def set(self, key, value, by=None):
        with self.db.transaction():
            exists = self.db.one("SELECT setting_key FROM PLATFORM_SETTING WHERE setting_key = ?", (key,))
            values = {"setting_value": to_json(value), "updated_at": utcnow(), "updated_by": by}
            if exists:
                self.db.update("PLATFORM_SETTING", values, "setting_key = ?", (key,))
            else:
                self.db.insert("PLATFORM_SETTING", {"setting_key": key, **values})
