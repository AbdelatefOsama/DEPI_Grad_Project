// Where threat findings come from (Amazon GuardDuty, or the NileTech threat detector where GuardDuty
// is not available). Set from the session at sign-in; pages use it for their wording.
let current = { source: "guardduty", name: "Amazon GuardDuty", short: "GuardDuty" };

export const detection = () => current;

export function setDetection(value) {
  if (value && value.short) current = value;
}
