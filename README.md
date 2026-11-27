# CLOUDSNARE

**Cloud Attack Surface Intelligence & Deception Platform for AWS**

Most security scanners tell you what *could* be attacked. CLOUDSNARE tells you
when someone *did*.

It continuously **maps** everything an AWS account exposes to the internet,
plants realistic **decoys** across that attack surface, **captures** every
attacker who takes the bait, **learns** from their behaviour, and — only with
human approval — **acts** to fix the real exposures.

```
   MAP  ->  DECEIVE  ->  CAPTURE  ->  LEARN  ->  ACT  ->  (back to MAP)
```

---

## What it does

| Stage | Module | What happens |
|-------|--------|--------------|
| **MAP** | `mapper/` | Scans six AWS services for internet-facing resources (public S3 buckets, open security-group ports, public EC2 instances, public RDS, public Lambda URLs, internet-facing load balancers), scores the exposure 0–100, and diffs snapshots to detect changes. |
| **DECEIVE** | `deception/` | Generates and deploys decoy S3 buckets with Terraform. Decoy names copy the style of the real resources so they blend in. Each decoy holds a honeytoken: a real, deny-all IAM access key. |
| **CAPTURE** | `capture/` | Reads CloudTrail and correlates events with the decoys. Any use of a honeytoken key is a **confirmed breach**, attributed to the exact decoy, key and source IP. |
| **LEARN** | `intelligence/` | Computes time to attack, builds an attack timeline, maps each action to a MITRE ATT&CK technique, and writes an incident report (AI-written when a model is available, otherwise from a template). |
| **ACT** | `remediation/` | Recommends fixes, waits for human approval, applies them, and reports. Never touches a decoy. |

On top of the loop:

| Component | Module | What it does |
|-----------|--------|--------------|
| **REST API** | `api/` | FastAPI back end exposing every stage, with interactive docs at `/docs`. |
| **SOC dashboard** | `dashboard/` | Single-file React console: threat state, Exposure Score, attack feed, intelligence and approve/apply controls. |
| **SOC Chat** | `rag/` | Retrieval-augmented chat. TF-IDF finds the relevant records and the model answers only from them, so it cannot invent events. |
| **Cloud Assistant** | `agent/` | Creates AWS resources from plain-English requests, using only four secure-by-default tools; anything that creates a resource waits for the user to confirm. |
| **Attacker simulation** | `attacker/` | Reproduces a credential-theft attack on demand, so the whole loop can be demonstrated reliably. |

---

## How the trap works

Each decoy is a public S3 bucket containing a `credentials.txt` file that looks
like a leaked production key. The key inside is **real**: Terraform creates an
IAM user for every decoy, attaches a policy that denies every action, and plants
that user's access key.

- The key **cannot do anything**: every call except "who am I?" is denied.
- But AWS **logs every attempt** to use it in CloudTrail, with the key ID and the
  caller's IP address.
- The key exists **only inside the decoy**, so any use of it is a confirmed
  breach, with no false positives.

A random string shaped like an AWS key would not work: AWS never logs a key that
does not exist, so the trap would be invisible.

---

## Architecture

```mermaid
flowchart TB
    UI["Analyst's browser<br/>React SOC dashboard"] <-->|JSON over HTTP| API["FastAPI REST API<br/>16 routes · cross-site write guard"]
    API <--> ENG
    subgraph ENG["Python engines (one package per stage)"]
        MAP["MAP<br/>scanner + Exposure Score"]
        DEC["DECEIVE<br/>decoys via Terraform"]
        CAP["CAPTURE<br/>CloudTrail correlation"]
        LEA["LEARN<br/>MITRE, timeline, report"]
        ACT["ACT<br/>approved fixes"]
        RAG["SOC Chat<br/>TF-IDF RAG"]
        AGT["Cloud Assistant<br/>tool-calling agent"]
        DATA[("JSON data store<br/>data/")]
    end
    ENG <-->|boto3 SDK and Terraform| AWS["AWS account<br/>S3 · EC2 · IAM · STS · CloudTrail · RDS · Lambda · ELB · CloudWatch · SNS"]
    RAG -.-> LLM["OpenRouter LLM<br/>MiniMax M3.1 Flash, Nemotron fallbacks"]
    AGT -.-> LLM
```

---

## Security by design

- **Least privilege, split by role.** The scanner policy
  (`iam/cloudsnare-scanner-policy.json`) grants only the read actions the code
  calls, plus CloudTrail lookup and the billing alarm. Remediation uses a
  *separate* policy (`iam/cloudsnare-remediation-policy.json`) limited to its
  three fixes.
- **Human-in-the-loop.** No real resource is changed, and the assistant creates
  nothing, without explicit confirmation.
- **Harmless honeytokens.** Planted keys are deny-all: powerless yet fully
  logged when used.
- **Decoys are protected.** Remediation never "fixes" a decoy, which would break
  the deception.
- **Precise fixes.** The security-group fix revokes only the rule that was
  approved, for both IPv4 and IPv6, and reports a failure if nothing matched.
- **Protected API.** Browser requests are accepted only from the dashboard's own
  origin, and cross-site state-changing requests are rejected.
- **No secrets in the repo.** AWS credentials come from `aws configure`; the AI
  key lives in `.env`. `.env`, Terraform state and the `data/` folder are
  gitignored.

---

## Setup

```bash
# 1. Create and activate a virtual environment (Python 3.12)
python -m venv myenv
myenv\Scripts\Activate.ps1        # Windows PowerShell
# source myenv/bin/activate       # macOS/Linux

# 2. Install dependencies
pip install -r requirements.txt

# 3. Configure AWS (stored locally, never in code)
aws configure

# 4. Local settings: copy the template, then fill in your alert email and
#    (optional) a free OpenRouter key for the AI features — https://openrouter.ai/keys
copy .env.example .env

# 5. Verify AWS, Terraform and the AI key, then set the $5 billing alarm
python scripts/verify_setup.py
python scripts/setup_billing_alarm.py
```

Requires an AWS account (the Free Tier is enough) and Terraform. Set
`CLOUDSNARE_TERRAFORM_BIN` in `.env` if Terraform is not at
`C:\terraform\terraform.exe`. The AI features are optional: without a key the
SOC Chat still returns the matching records, and the incident report uses a
built-in template.

---

## Running the loop

For a live demonstration, use the numbered scripts in `demo/`; see
[demo/DEMO_STEPS.md](demo/DEMO_STEPS.md). The stages can also be run directly:

```bash
python -m mapper.run_mapper            # MAP: scan the attack surface
python -m deception.deploy             # DECEIVE: plant decoys (add --plan to preview)
python -m attacker.simulate            # (demo) run the attacker
python -m capture.watch --loop         # CAPTURE: watch CloudTrail until the breach appears
python -m intelligence.run_intel       # LEARN: intelligence + incident report
python -m remediation.remediate        # ACT: recommend, --approve-all, then --apply
```

CloudTrail usually takes **5–15 minutes** to make an event searchable, so run
the attacker a few minutes before you need the breach to show.

Launch the console:

```bash
python launch.py                       # starts the API and opens the dashboard
# or: uvicorn api.main:app --port 8000  ->  http://localhost:8000/dashboard
```

Clean up when done:

```bash
python demo/cleanup_destroy_decoys.py         # remove decoys and honeytoken users
python demo/cleanup_destroy_public_bucket.py  # remove the demo's public bucket
python demo/cleanup_reset_demo_data.py        # clear local data
```

---

## Results

Measured on the working system against a live AWS account (ap-south-1):

| Measurement | Result |
|-------------|--------|
| Live demonstration | Stolen honeytoken used twice; both calls captured as **CONFIRMED BREACH** |
| Decoy deployment | 7 Terraform resources per decoy; 21 for three decoys in one plan |
| Full scan of six services | 2.79 s (median of 3) |
| API response time | 3–5 ms median per route |
| SOC Chat retrieval | 11.3 ms per query at 4,000 records |
| Defects found by end-to-end testing | 12, all fixed |

Run the unit tests with:

```bash
python -m unittest discover -s tests
```

---

## Project structure

```
mapper/         MAP: scanner, Exposure Score, snapshots and diffs
deception/      DECEIVE: decoy naming, honeytoken ids, Terraform generator, deploy
capture/        CAPTURE: CloudTrail reader, correlation engine, watch loop
intelligence/   LEARN: analysis, MITRE mapping, incident report
remediation/    ACT: fix library, approval state machine
api/            FastAPI back end
dashboard/      Single-file React SOC console
rag/            SOC Chat: corpus builder, TF-IDF retriever
agent/          Cloud Assistant: LLM client with fallback, tools, orchestrator
attacker/       Attacker simulation for demonstrations
demo/           Numbered demonstration and clean-up scripts
scripts/        Setup check, billing alarm, demo bucket, data reset
iam/            Least-privilege IAM policies
tests/          Unit tests
```

Presentation material: [PRESENTATION.md](PRESENTATION.md) and
[SPEAKER_NOTES.md](SPEAKER_NOTES.md).

---

## Tech stack

| Area | Technologies |
|------|--------------|
| Language and cloud SDK | Python 3.12, boto3 |
| Infrastructure as Code | Terraform 1.15, AWS provider 5.x |
| Back end | FastAPI, Uvicorn, Pydantic |
| Front end | React 18, Babel (no build step) |
| AWS services | CloudTrail, IAM, STS, S3, EC2, RDS, Lambda, ELB, CloudWatch, SNS |
| AI | OpenRouter (MiniMax M3.1 Flash, NVIDIA Nemotron fallbacks), optional Anthropic Claude, TF-IDF retrieval |
| Testing and config | unittest, python-dotenv |

---

## Honest positioning

CLOUDSNARE is a student-scale implementation of **cloud deception-based threat
intelligence**, the same category that commercial platforms such as Wiz and
Acalvio work in. It combines three real security domains (attack surface
management, deception and threat intelligence) into one working loop. It is not
a claim of a novel idea; it is a working, self-built version, made to understand
how these systems work end to end.

## Limitations and future work

Detection waits on CloudTrail's delay; the system covers one account and one
region; and retrieval matches words rather than meaning. Next steps: instant
breach alerts through SNS, near-real-time detection through EventBridge, more
kinds of decoys (IAM roles, Secrets Manager), parallel scanning, semantic
retrieval, multi-account and multi-cloud support, and dashboard authentication.

---

## Team

VII Semester Major Project, Department of Computer Science and Engineering,
Shri Ramdeobaba College of Engineering and Management, Nagpur (2026–27).

**Guide:** Prof. Ankita Jaiswal

**Team:** Kaustubh Sharma, Krish Sharma, Venushree Sharma, Shravan Chaudhari,
Hitesh Chandak
