"""
CLOUDSNARE — Setup verification.

Run this FIRST, before anything else. It confirms:
  1. Your AWS credentials are configured and working.
  2. Which AWS account you're pointed at (so you don't
     accidentally run CLOUDSNARE against the wrong account).
  3. Your region is set.
  4. Terraform is installed (needed to deploy decoys).
  5. An LLM key is set (optional — needed for AI answers in the chat).

Usage:
    python scripts/verify_setup.py
"""

import sys
import os
import subprocess

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import boto3
from botocore.exceptions import NoCredentialsError, ClientError
from config import AWS_REGION, TERRAFORM_BIN, LLM_PROVIDER, LLM_MODEL


def main():
    print("=== CLOUDSNARE setup check ===\n")
    try:
        sts = boto3.client("sts", region_name=AWS_REGION)
        identity = sts.get_caller_identity()
    except NoCredentialsError:
        print("[X] No AWS credentials found.")
        print("    Run `aws configure` and enter your access key + secret.")
        sys.exit(1)
    except ClientError as e:
        print(f"[X] AWS rejected the request: {e}")
        sys.exit(1)

    print(f"[+] Credentials work.")
    print(f"[+] Account ID : {identity['Account']}")
    print(f"[+] Identity   : {identity['Arn']}")
    print(f"[+] Region     : {AWS_REGION}")

    try:
        ver = subprocess.run([TERRAFORM_BIN, "version"], capture_output=True,
                             text=True, timeout=30).stdout.splitlines()[0]
        print(f"[+] Terraform  : {ver}")
    except (OSError, IndexError, subprocess.SubprocessError):
        print(f"[X] Terraform not found at {TERRAFORM_BIN}")
        print("    Install it, or set CLOUDSNARE_TERRAFORM_BIN in .env. "
              "Needed to deploy decoys.")

    from agent.llm import available
    if available():
        print(f"[+] AI chat    : {LLM_PROVIDER} key set (model {LLM_MODEL})")
    else:
        key = "OPENROUTER_API_KEY" if LLM_PROVIDER == "openrouter" else "ANTHROPIC_API_KEY"
        print(f"[i] AI chat    : no {key} — chat runs in retrieval-only mode.")

    print("\n[!] Confirm the Account ID above is your ISOLATED CLOUDSNARE account,")
    print("    NOT a personal or production account.")


if __name__ == "__main__":
    main()
