"""Role-based access control. The server enforces this table on every API call;
the front end only uses it to decide what to render."""

ROLES = {
    "admin": {"label": "Admin", "summary": "Full access to every page, every action and platform administration."},
    "analyst": {"label": "SOC Analyst", "summary": "Monitors threats and alarms, investigates logs, adds notes to incidents."},
    "responder": {"label": "Incident Responder", "summary": "Handles incidents, rolls back isolations, runs response drills."},
    "network": {"label": "Network Engineer", "summary": "Network and edge security: VPCs, security groups, NACLs, VPN, WAF."},
    "auditor": {"label": "Auditor", "summary": "Read-only compliance checks and reports."},
}

PAGES = {
    "dashboard": ["admin", "analyst", "responder", "network"],
    "threats": ["admin", "analyst"],
    "alarms": ["admin", "analyst"],
    "incidents": ["admin", "analyst", "responder"],
    "response": ["admin", "responder"],
    "lab": ["admin", "responder"],
    "investigation": ["admin", "analyst"],
    "network": ["admin", "network"],
    "edge": ["admin", "network"],
    "compliance": ["admin", "auditor"],
    "reports": ["admin", "auditor"],
    "users": ["admin"],
    "audit": ["admin"],
    "config": ["admin"],
}

ACTIONS = {
    "incident.transition": ["admin", "responder"],
    "incident.rollback": ["admin", "responder"],
    "incident.note": ["admin", "responder", "analyst"],
    "runbook.check": ["admin", "responder"],
    "finding.archive": ["admin", "analyst"],
    "simulate.run": ["admin", "responder"],
    "query.run": ["admin", "analyst"],
    "resource.exclude": ["admin"],
    "users.manage": ["admin"],
    "settings.manage": ["admin"],
}


def can_open(role, page):
    return role in PAGES.get(page, [])


def can(role, action):
    return role in ACTIONS.get(action, [])


def pages_for(role):
    return [page for page, roles in PAGES.items() if role in roles]


def actions_for(role):
    return [action for action, roles in ACTIONS.items() if role in roles]
