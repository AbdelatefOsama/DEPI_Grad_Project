"""Wires the service together and runs the background sync."""

import logging
import threading

from . import __version__
from .api import register
from .audit import Audit
from .auth import Auth
from .aws import Aws, classify
from .config import Config
from .db import Database
from .roster import Roster
from .server import App
from .services.incidents import Incidents
from .settings import Settings

log = logging.getLogger("niletech")


class Context:
    def __init__(self, config):
        self.version = __version__
        self.config = config
        self.db = Database(config)
        self.aws = Aws(config)
        self.audit = Audit(self.db)
        self.settings = Settings(self.db)
        self.auth = Auth(config, self.db, self.audit, self.settings)
        self.incidents = Incidents(self.db, self.aws, self.settings)
        self.roster = Roster(config, self.db, self.aws, self.audit)


def create_app(config=None):
    config = config or Config.from_env()
    problems = config.problems()
    if problems:
        raise SystemExit("Configuration error:\n  - " + "\n  - ".join(problems))
    ctx = Context(config)
    ctx.db.migrate(log.info)
    if ctx.roster.enabled:
        try:
            ctx.roster.sync()  # before the setup check: the list may already name the first admin
        except Exception as error:  # noqa: BLE001 - start anyway; check and the Users page show the problem
            log.warning("Could not read the user list %s: %s", ctx.roster.parameter, classify(error).message)
    token = ctx.auth.ensure_setup_token()
    if token:
        log.warning("First run: open the platform and create the first admin with the setup token in %s", ctx.auth.setup_token_path)
    app = App(config)
    app.authenticate = ctx.auth.authenticate
    app.authorize = ctx.auth.authorize
    app.session_cookie = ctx.auth.cookie
    app.after_request.append(ctx.db.close)  # one connection per request thread, closed when it ends
    register(app, ctx)
    return app, ctx


class SyncThread(threading.Thread):
    def __init__(self, ctx):
        super().__init__(name="guardduty-sync", daemon=True)
        self.ctx = ctx
        self.stop_event = threading.Event()

    def run(self):
        self.stop_event.wait(3)
        while not self.stop_event.is_set():
            try:
                self.ctx.incidents.sync()
            except Exception as error:  # noqa: BLE001 - keep syncing; the error shows on the dashboard
                err = classify(error)
                self.ctx.incidents.last_error = err.message
                log.warning("GuardDuty sync failed: %s", err.message)
            try:
                self.ctx.roster.sync_if_due()
            except Exception as error:  # noqa: BLE001
                log.warning("User list sync failed: %s", classify(error).message)
            finally:
                self.ctx.db.close()
            self.stop_event.wait(self.ctx.config.sync_interval)
