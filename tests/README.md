# Automated validation tests

Two Bash scripts that run the validation test plan ([docs/05-testing/validation-tests.md](../docs/05-testing/validation-tests.md))
from **AWS CloudShell**, with the console user's own permissions: no access keys, nothing deleted.
Upload the script (CloudShell: Actions → Upload file) and run it. Each test prints PASS, FAIL or SKIP with its evidence,
and a report is saved in the CloudShell home folder.

| Script | Tests | Notes |
| --- | --- | --- |
| `niletech-tests.sh` | N1, N4–N11, L1–L5, T2, T4 | Commands reach the instances through SSM Run Command. |
| `niletech-tests.sh drill` | the above + T1/D3 | A mining-pool connection from `niletech-drill-target`: the instance is isolated automatically. Roll it back afterwards in the platform (Incidents → Rollback, test D4). Run the drill once a day: the detector treats a repeat on the same day as the same finding. |
| `niletech-edge-tests.sh` | N2, N3, E1, E2, E4, E3 | Needs the CloudFront distribution deployed. E3 runs last: the rate rule blocks the CloudShell IP for a few minutes. |

D1, D2, D4, D6, M1 and P1–P3 are run by hand in the platform and the console, as the test plan describes.
Results of the 7 December 2026 run: [docs/05-testing/validation-results-2026-12-07.md](../docs/05-testing/validation-results-2026-12-07.md).
