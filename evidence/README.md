# Evidence

| Folder | What it shows |
| --- | --- |
| [2026-11-25-edge](2026-11-25-edge) | First deployment with CloudFront and AWS WAF: Terraform outputs, the static site and `/app/` served through CloudFront, the dashboard with WAF blocks, and the C2 DNS drill contained in 17 s. `edge-evidence-2026-11-25.pdf` puts the six screenshots on captioned pages. |
| [2026-12-07-validation](2026-12-07-validation) | The validation run of 7 December 2026: raw CloudShell reports of both script runs, screenshots named after their test ID (N1, N2, N3, E1, E2, M1, D3) and `test-evidence-2026-12-07.pdf`. |

In `run-2-corrected-script-1333utc.txt`, T2 reads FAIL only because the drill instance was still isolated from the T1 drill
at 13:26; T2 passed in `run-1-with-drill-1322utc.txt`. The script now reports SKIP in that case.
