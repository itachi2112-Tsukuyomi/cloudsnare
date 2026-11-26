# CLOUDSNARE — Demo Steps (Practical Demonstration)

Run each script in order from the **project root** with your venv active.

## The Demo Loop

| Step | Script | What it does |
|------|--------|-------------|
| 1 | `python demo/step1_create_public_bucket.py` | Creates a public S3 bucket (the "misconfiguration" to detect) |
| 2 | `python demo/step2_scan_attack_surface.py` | Scans AWS for all internet-facing resources (MAP) |
| 3 | `python demo/step3_deploy_decoys.py` | Deploys decoy buckets with honeytokens via Terraform (DECEIVE) |
| 4 | `python demo/step4_simulate_attacker.py` | Runs a scripted attacker who steals and uses a honeytoken key |
| 5 | `python demo/step5_detect_breach.py` | Reads CloudTrail and detects the honeytoken usage (CAPTURE) |
| 6 | `python demo/step6_analyze_attack.py` | Analyzes the attack: timeline, MITRE mapping, report (LEARN) |
| 7 | `python demo/step7_remediate.py` | Shows fix recommendations, approve and apply (ACT) |
| 8 | `python demo/step8_launch_dashboard.py` | Opens the SOC dashboard in your browser |

## Before the audience arrives

CloudTrail takes **about 5–15 minutes** to make an event searchable, so run the
slow part early:

1. `python scripts/verify_setup.py` — confirms AWS, Terraform and the AI key.
2. `python demo/cleanup_reset_demo_data.py` — clean dashboard state.
3. Steps 1–4 (create bucket, scan, deploy decoys, run the attacker).
4. Leave the watcher running until the breach shows up, then Ctrl+C:
   `python -m capture.watch --loop`
5. Step 6, then step 8 to open the dashboard.

By the time you present, the dashboard already shows a CONFIRMED BREACH.

## During the talk

- **Replay the attack live** with pauses between phases, and narrate
  recon → target → loot → use:
  `python demo/step4_simulate_attacker.py --step`
- **Remediation**: on the dashboard, click Approve, then Apply approved, then
  Run scan to show the exposure is gone. Nothing changes without approval, and
  decoys are never touched.
- **API**: open http://localhost:8000/docs to show the REST layer.

## Cleanup (after the demo)

| Script | What it does |
|--------|-------------|
| `python demo/cleanup_destroy_decoys.py` | Tears down all decoy buckets and honeytoken IAM users |
| `python demo/cleanup_destroy_public_bucket.py` | Deletes the public bucket from Step 1 |
| `python demo/cleanup_reset_demo_data.py` | Clears local data files for a fresh run |

## Notes

- Activate the venv first: `myenv\Scripts\Activate.ps1` (Windows) or `source myenv/bin/activate` (Linux/Mac)
- Step 5 checks once; re-run it (or use the `--loop` watcher above) until the breach appears. Captures are kept between runs.
- Step 7 has sub-commands: run it plain to see recommendations, then with `--approve-all`, then `--apply`
