# CATEGORY: Cloud
import argparse
import json
import sys
import time
import boto3
from botocore.exceptions import BotoCoreError, ClientError

# The runner starts a tool with its own directory on sys.path, so a sibling
# module imports by name. This keeps that true for a harness that loads the file
# directly, too.
import os as _contract_os
import sys as _contract_sys

_contract_sys.path.insert(0, _contract_os.path.dirname(_contract_os.path.abspath(__file__)))
import _contract  # noqa: E402

# Count the traffic this tool sends: the envelope carries requests_sent.
_contract.count_requests()

TOOL_NAME = "s3_audit_tool"
VERSION = "1.0"

def safe_call(func, *args, **kwargs):
    """Wrap boto3 calls with try/except and sleep."""
    try:
        response = func(*args, **kwargs)
        time.sleep(0.5)
        return response, None
    except (BotoCoreError, ClientError) as e:
        time.sleep(0.5)
        return None, str(e)

def get_account_id(sts_client):
    resp, err = safe_call(sts_client.get_caller_identity)
    if err:
        return "unknown", f"Failed to get account ID: {err}"
    return resp.get("Account", "unknown"), None

def list_buckets(s3_client):
    resp, err = safe_call(s3_client.list_buckets)
    if err:
        return [], f"Failed to list buckets: {err}"
    buckets = [b["Name"] for b in resp.get("Buckets", [])]
    return buckets, None

def get_public_access_block(s3_client, bucket):
    resp, err = safe_call(s3_client.get_public_access_block, Bucket=bucket)
    if err:
        return None, err
    return resp.get("PublicAccessBlockConfiguration", {}), None

def get_encryption(s3_client, bucket):
    resp, err = safe_call(s3_client.get_bucket_encryption, Bucket=bucket)
    if err:
        # If the error is that encryption is not configured, treat as None
        if isinstance(err, str) and "ServerSideEncryptionConfigurationNotFoundError" in err:
            return None, None
        return None, err
    return resp.get("ServerSideEncryptionConfiguration", {}), None

def count_objects(s3_client, bucket):
    paginator = s3_client.get_paginator('list_objects_v2')
    try:
        total = 0
        for page in paginator.paginate(Bucket=bucket):
            time.sleep(0.5)
            total += page.get('KeyCount', 0)
        return total, None
    except (BotoCoreError, ClientError) as e:
        return None, str(e)

PUBLIC_BLOCK_KEYS = ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy",
                     "RestrictPublicBuckets")


def classify(bucket_info):
    """What one bucket's settings say, as findings.

    The audit recorded the public-access block and the encryption state in
    results and only ever turned API *errors* into findings, so an account with a
    public, unencrypted bucket produced "completed" with no findings at all.
    """
    out = []
    name = bucket_info.get("name")
    block = bucket_info.get("public_access_block")
    if block == "error":
        pass
    elif not isinstance(block, dict):
        out.append(_contract.finding(
            title="Bucket %s has no public access block" % name,
            severity="high",
            kind="s3_no_public_access_block",
            detail="the account has no Block Public Access configuration on this bucket",
            checked="read the public access block for %s" % name,
            evidence_items=[_contract.evidence("response", "public access block", "absent")],
            why_it_matters="One policy change is all that stands between the bucket and the "
                           "open internet.",
            remediation="Enable all four Block Public Access settings.",
        ))
    else:
        off = [key for key in PUBLIC_BLOCK_KEYS if not block.get(key)]
        if off:
            out.append(_contract.finding(
                title="Bucket %s does not block public access" % name,
                severity="high",
                kind="s3_public_access_block",
                detail="these settings are off: %s" % ", ".join(off),
                checked="read the public access block for %s" % name,
                evidence_items=[_contract.evidence("response", "public access block",
                                                   ", ".join(off))],
                why_it_matters="With a block setting off, a single bucket policy makes the "
                               "objects public.",
                remediation="Turn the four Block Public Access settings on.",
            ))
    encryption = bucket_info.get("encryption")
    if encryption == "not_enabled":
        out.append(_contract.finding(
            title="Bucket %s is not encrypted at rest" % name,
            severity="medium",
            kind="s3_no_encryption",
            detail="no default server-side encryption is configured",
            checked="read the bucket encryption for %s" % name,
            evidence_items=[_contract.evidence("response", "encryption", "not configured")],
            why_it_matters="Anyone who reaches the stored objects reads them in the clear.",
            remediation="Set default encryption (SSE-S3 or SSE-KMS).",
        ))
    return out


def run_audit(region):
    findings = []
    diagnostics = []
    results = {"buckets": []}
    session_kwargs = {}
    if region:
        session_kwargs["region_name"] = region
    session = boto3.Session(**session_kwargs)

    sts = session.client('sts')
    s3 = session.client('s3')

    account_id, err = get_account_id(sts)
    if err:
        # Not a finding about the buckets: the account was never read.
        diagnostics.append({"check": "sts", "message": err})

    bucket_names, err = list_buckets(s3)
    if err:
        diagnostics.append({"check": "list buckets", "message": err})
        return _contract.not_checked(
            tool=TOOL_NAME, target=account_id,
            reason="the buckets could not be listed: %s" % err,
            check="list buckets", results=results)

    for bucket in bucket_names:
        bucket_info = {"name": bucket}
        # Public Access Block
        pab, err = get_public_access_block(s3, bucket)
        if err:
            diagnostics.append({"check": "public access block",
                                "message": "%s: %s" % (bucket, err)})
            bucket_info["public_access_block"] = "error"
        else:
            bucket_info["public_access_block"] = pab

        # Encryption
        enc, err = get_encryption(s3, bucket)
        if err:
            diagnostics.append({"check": "encryption", "message": "%s: %s" % (bucket, err)})
            bucket_info["encryption"] = "error"
        else:
            bucket_info["encryption"] = enc if enc else "not_enabled"

        # Object count
        count, err = count_objects(s3, bucket)
        if err:
            diagnostics.append({"check": "object count",
                                "message": "%s: %s" % (bucket, err)})
            bucket_info["object_count"] = "error"
        else:
            bucket_info["object_count"] = count

        results["buckets"].append(bucket_info)
        findings.extend(classify(bucket_info))

    return _contract.report(
        tool=TOOL_NAME,
        target=account_id,
        status="completed",
        summary=("%s: %d bucket(s) read, %d finding(s), %d check(s) failed."
                 % (account_id, len(results["buckets"]), len(findings), len(diagnostics))),
        findings=findings,
        results=results,
        diagnostics=diagnostics,
        extra={"version": VERSION},
    )

def self_test():
    """Offline: classify fabricated bucket settings, which is the logic that decides
    whether a bucket is reported. The old self-test only built a client."""
    open_bucket = {"name": "open", "public_access_block": {
        "BlockPublicAcls": False, "IgnorePublicAcls": False,
        "BlockPublicPolicy": True, "RestrictPublicBuckets": True},
        "encryption": "not_enabled"}
    clean_bucket = {"name": "clean", "public_access_block": {
        "BlockPublicAcls": True, "IgnorePublicAcls": True,
        "BlockPublicPolicy": True, "RestrictPublicBuckets": True},
        "encryption": {}}
    open_findings = classify(open_bucket)
    clean_findings = classify(clean_bucket)
    passed = len(open_findings) == 2 and not clean_findings
    print(json.dumps(_contract.report(
        tool=TOOL_NAME,
        target="local fixtures",
        status="self-test passed" if passed else "self-test failed",
        summary="Self-test %s: an open bucket produces two findings and a clean one none."
                % ("passed" if passed else "failed"),
        findings=[],
        results={"open": [f["title"] for f in open_findings],
                 "clean": [f["title"] for f in clean_findings]},
        diagnostics=[] if passed else [{"check": "self_test",
                                        "message": "classification did not match the fixtures"}],
        error=None if passed else "classification did not match the fixtures",
    ), indent=2))
    sys.exit(0 if passed else 1)


def main():
    parser = argparse.ArgumentParser(description="S3 bucket audit tool")
    parser.add_argument("--region", help="AWS region to use")
    parser.add_argument("--self-test", action="store_true", help="Run self-test and exit")
    args = parser.parse_args()

    if args.self_test:
        self_test()

    audit_result = run_audit(args.region)
    print(json.dumps(audit_result, indent=2))

if __name__ == "__main__":
    main()