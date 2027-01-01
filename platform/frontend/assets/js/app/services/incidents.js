// Incident labels, allowed status changes (labels only — the server enforces them) and runbooks.

export const STATUS = {
  open: { label: "Open", tone: "crit" },
  contained: { label: "Contained", tone: "warn" },
  investigating: { label: "Investigating", tone: "info" },
  resolved: { label: "Resolved", tone: "ok" },
  false_positive: { label: "False positive", tone: "plain" },
};

export const ACTIVE = ["open", "contained", "investigating"];

export const TRANSITION_LABEL = {
  contained: { label: "Mark contained", hint: "Use when the instance was isolated by hand." },
  investigating: { label: "Start investigation" },
  resolved: { label: "Resolve" },
  false_positive: { label: "Close as false positive" },
};

// ---------- Runbooks (NIST SP 800-61 phases) ----------
export const RUNBOOKS = [
  {
    id: "compromised-ec2",
    title: "Compromised EC2 instance",
    summary: "Use after the isolate-instance playbook has contained an instance. The playbook covers containment; people cover analysis, eradication and recovery.",
    phases: [
      { name: "Detection & analysis", steps: [
        { id: "cmp-1", text: "Read the GuardDuty finding: type, severity, affected instance and first-seen time." },
        { id: "cmp-2", text: "Verify automated containment: quarantine-sg attached, instance out of the target group, snapshot completed." },
      ] },
      { name: "Containment", steps: [
        { id: "cmp-3", text: "Run “Activity for an IP address” in Log investigation with the instance's private IP: after isolation, its flows must be REJECT only." },
        { id: "cmp-4", text: "Revoke credentials the instance could reach: instance-role sessions, application secrets, API keys." },
      ] },
      { name: "Eradication", steps: [
        { id: "cmp-5", text: "Restore the snapshot to a volume in the forensic subnet and find the entry point and persistence." },
        { id: "cmp-6", text: "Fix the root cause: patch, close the exposure, rotate keys." },
      ] },
      { name: "Recovery", steps: [
        { id: "cmp-7", text: "Confirm the Auto Scaling replacement is healthy in app-tg." },
        { id: "cmp-8", text: "Terminate the compromised instance once the evidence is preserved." },
      ] },
      { name: "Post-incident", steps: [
        { id: "cmp-9", text: "Write lessons learned and update detections, alarms or the playbook." },
      ] },
    ],
  },
  {
    id: "false-positive",
    title: "Roll back a false positive",
    summary: "Use when an isolated instance turns out to be healthy, for example during a planned load test.",
    phases: [
      { name: "Confirm", steps: [
        { id: "rb-1", text: "Confirm with the system owner that the activity was expected." },
      ] },
      { name: "Restore", steps: [
        { id: "rb-2", text: "Restore the original security groups from the IR-OriginalSGs tag (Rollback in the incident)." },
        { id: "rb-3", text: "Re-attach the instance to its Auto Scaling group and check it is healthy." },
      ] },
      { name: "Prevent repeats", steps: [
        { id: "rb-4", text: "Add a GuardDuty suppression rule or adjust the detection." },
        { id: "rb-5", text: "Close the incident as a false positive with the reason." },
      ] },
    ],
  },
];

export function runbookById(id) {
  return RUNBOOKS.find((r) => r.id === id) || RUNBOOKS[0];
}

export function runbookProgress(runbook, steps) {
  const all = runbook.phases.flatMap((p) => p.steps);
  return { done: all.filter((s) => steps?.[s.id]).length, total: all.length };
}
