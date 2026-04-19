import boto3
import dotenv
import json
import sys
import argparse
import logging
from typing import List, Dict, Any
import os

dotenv.load_dotenv('services-migration-vars.env')

session = boto3.session.Session(region_name = 'us-east-1')
kms_client = session.client('kms')
TARGET_ACCOUNT = os.getenv('TARGET_ACCOUNT')

def list_all_keys(kms_client) -> List[str]:
    """Return a list of all KMS key IDs in the account."""
    key_ids = []
    paginator = kms_client.get_paginator('list_keys')
    for page in paginator.paginate():
        for key in page.get('Keys', []):
            key_ids.append(key['KeyId'])
    return key_ids

def get_key_policy(kms_client, key_id: str) -> Dict[str, Any]:
    """Retrieve the current policy JSON for the given key."""
    response = kms_client.get_key_policy(
        KeyId=key_id
    )
    policy_json = json.loads(response['Policy'])
    return policy_json

def build_statement_for_account(account_id: str, key_id: str) -> Dict[str, Any]:
    """Create a KMS policy statement that allows the account root principal to do everything."""
    return {
        "Sid": f"AllowAccessToAccount{account_id}",
        "Effect": "Allow",
        "Principal": {"AWS": f"arn:aws:iam::{account_id}:root"},
        "Action": [
            "kms:Encrypt",
            "kms:Decrypt",
            "kms:ReEncrypt*",
            "kms:GenerateDataKey*",
            "kms:DescribeKey"
        ],
        "Resource": f"arn:aws:kms:{session.region_name}:{session.client('sts').get_caller_identity()['Account']}:key/{key_id}"
    }

def add_or_update_statement(policy: Dict[str, Any], new_statement: Dict[str, Any], account_id: str) -> bool:
    """
    Add a new statement for the account or update an existing one.
    Returns True if the policy was modified, False otherwise.
    """
    modified = False
    for idx, stmt in enumerate(policy.get('Statement', [])):
        principals = stmt.get('Principal', {})
        aws_vals = principals.get('AWS', [])
        if isinstance(aws_vals, str):
            aws_vals = [aws_vals]
        if f"arn:aws:iam::{account_id}:root" in aws_vals:
            # Replace the entire statement
            policy['Statement'][idx] = new_statement
            modified = True
            break

    if not modified:
        # Append new statement
        policy.setdefault('Statement', []).append(new_statement)
        modified = True

    return modified

def update_key_policy(kms_client, key_id: str, policy: Dict[str, Any]) -> None:
    """Write the updated policy back to KMS."""
    kms_client.put_key_policy(
        KeyId=key_id,
        Policy=json.dumps(policy)
    )
    logging.info(f"Policy updated for key {key_id}")

key_ids = list_all_keys(kms_client)
key_policies = []
statement_additions = []
new_statements = []
modifieds = []
for key_id in key_ids:
    key_policy = get_key_policy(kms_client, key_id)
    key_policies.append(key_policy)
    statement_addition = build_statement_for_account(TARGET_ACCOUNT, key_id)
    statement_additions.append(statement_addition)
    modified = add_or_update_statement(key_policy, statement_addition, TARGET_ACCOUNT)
    modifieds.append(modified)
    new_statements.append(key_policy)
    if modified:
        try:
            update_key_policy(kms_client, key_id, key_policy)
        except Exception as e:
            print(f"Could not update KMS key policy. Error: {e}")
