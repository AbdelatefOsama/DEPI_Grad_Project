# API reference

All endpoints are under `/api/`, take and return JSON, and are served by the backend through nginx.
Requests that change something (POST, PUT, PATCH, DELETE) must send the header `X-NileTech-Request: 1`.
Errors are `{"error": "<code>", "message": "..."}` with status 400, 401 (signed out), 403 (role or CSRF), 404, 409, 422 (validation, with `field`), 423 (locked), 429, 502 (AWS error).
Responses for live AWS data wrap each section as `{"ok": true, "data": ...}` or `{"ok": false, "kind": "not_configured|denied|missing|error", "message": ...}`.
Background requests can add `?passive=1` so they don't extend an idle session.

| Method | Path | Who can call it |
|---|---|---|
| GET | `/api/health` | anyone |
| GET | `/api/setup` | anyone |
| POST | `/api/setup` | anyone |
| POST | `/api/auth/login` | anyone |
| GET | `/api/auth/session` | anyone |
| POST | `/api/auth/password` | during sign-in (change_password, active) |
| GET | `/api/auth/enrol` | during sign-in (enrol) |
| POST | `/api/auth/enrol` | during sign-in (enrol) |
| POST | `/api/auth/mfa` | during sign-in (mfa) |
| POST | `/api/auth/logout` | anyone |
| GET | `/api/dashboard` | admin, analyst, responder, network |
| GET | `/api/threats` | admin, analyst |
| GET | `/api/threats/{finding_id}` | admin, analyst |
| POST | `/api/threats/{finding_id}/archive` | admin, analyst · action `finding.archive` |
| POST | `/api/threats/sync` | admin, analyst |
| GET | `/api/incidents` | admin, analyst, responder |
| GET | `/api/incidents/{incident_id}` | admin, analyst, responder |
| POST | `/api/incidents/{incident_id}/status` | admin, responder · action `incident.transition` |
| POST | `/api/incidents/{incident_id}/notes` | admin, analyst, responder · action `incident.note` |
| POST | `/api/incidents/{incident_id}/runbook` | admin, responder · action `runbook.check` |
| POST | `/api/incidents/{incident_id}/rollback` | admin, responder · action `incident.rollback` |
| GET | `/api/alarms` | admin, analyst |
| GET | `/api/response` | admin, responder |
| GET | `/api/investigation` | admin, analyst |
| POST | `/api/investigation/run` | admin, analyst · action `query.run` |
| GET | `/api/investigation/run/{execution_id}` | admin, analyst · action `query.run` |
| GET | `/api/network` | admin, network |
| GET | `/api/edge` | admin, network |
| GET | `/api/compliance` | admin, auditor |
| GET | `/api/reports/{kind}` | admin, auditor |
| GET | `/api/lab` | admin, responder |
| POST | `/api/lab/run` | admin, responder · action `simulate.run` |
| GET | `/api/users` | admin |
| POST | `/api/users` | admin · action `users.manage` |
| PATCH | `/api/users/{user_id}` | admin · action `users.manage` |
| POST | `/api/users/{user_id}/reset-mfa` | admin · action `users.manage` |
| POST | `/api/users/{user_id}/reset-password` | admin · action `users.manage` |
| POST | `/api/users/{user_id}/unlock` | admin · action `users.manage` |
| GET | `/api/audit` | admin |
| GET | `/api/audit/export` | admin |
| GET | `/api/config` | admin |
| PUT | `/api/config/idle` | admin · action `settings.manage` |
| PUT | `/api/config/threshold` | admin · action `settings.manage` |
| PUT | `/api/config/auto-isolation` | admin · action `settings.manage` |
| POST | `/api/config/recipients` | admin · action `settings.manage` |
| DELETE | `/api/config/recipients` | admin · action `settings.manage` |
| PUT | `/api/config/exclude` | admin · action `resource.exclude` |
