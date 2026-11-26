"""
CLOUDSNARE Deception Engine — honeytoken tracking ids.

The honeytoken itself is a real IAM access key with a deny-all policy, created
by Terraform (terraform_gen.py) and planted in each decoy's credentials.txt.
A random AKIA-shaped string would never show up in CloudTrail, because AWS only
logs keys that exist. This module issues the id that ties a decoy to its key.
"""

import uuid


def generate_honeytoken(decoy_name):
    return {"token_id": uuid.uuid4().hex[:12], "decoy": decoy_name}
