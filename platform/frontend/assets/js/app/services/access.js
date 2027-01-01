// Page labels and navigation groups. Which pages and actions a user has comes from
// the server (/api/auth/session); the server enforces the same rules on every call.

export const PAGES = {
  dashboard: { label: "Dashboard", icon: "grid", group: "Monitor" },
  threats: { label: "Threats", icon: "radar", group: "Monitor" },
  alarms: { label: "Alarms", icon: "bell", group: "Monitor" },
  incidents: { label: "Incidents", icon: "flag", group: "Respond" },
  response: { label: "Automated response", icon: "play", group: "Respond" },
  lab: { label: "Response drills", icon: "terminal", group: "Respond" },
  investigation: { label: "Log investigation", icon: "search", group: "Investigate" },
  network: { label: "Network security", icon: "network", group: "Protect" },
  edge: { label: "Edge security", icon: "shield", group: "Protect" },
  compliance: { label: "Compliance", icon: "check", group: "Govern" },
  reports: { label: "Reports", icon: "book", group: "Govern" },
  users: { label: "Users & roles", icon: "lock", group: "Administration" },
  audit: { label: "Audit log", icon: "eye", group: "Administration" },
  config: { label: "Platform settings", icon: "server", group: "Administration" },
};

export const ACTION_LABELS = {
  "incident.transition": "Change incident status",
  "incident.rollback": "Roll back an isolation",
  "incident.note": "Add incident notes",
  "runbook.check": "Tick runbook steps",
  "finding.archive": "Archive findings",
  "simulate.run": "Run response drills",
  "query.run": "Run Athena queries",
  "resource.exclude": "Exclude instances from isolation",
  "users.manage": "Manage users and roles",
  "settings.manage": "Change platform settings",
};

export const GROUP_ORDER = ["Monitor", "Respond", "Investigate", "Protect", "Govern", "Administration"];
