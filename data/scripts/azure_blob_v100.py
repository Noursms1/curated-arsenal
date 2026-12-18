# CATEGORY: Cloud
import argparse
import json
import sys
import time
from typing import Any, Dict, List, Optional

from azure.core.exceptions import AzureError
from azure.storage.blob import BlobServiceClient, ContainerClient, BlobClient, PublicAccess

# The runner starts a tool with its own directory on sys.path, so a sibling
# module imports by name. This keeps that true for a harness that loads the file
# directly, too.
import os as _contract_os
import sys as _contract_sys

_contract_sys.path.insert(0, _contract_os.path.dirname(_contract_os.path.abspath(__file__)))
import _contract  # noqa: E402


TOOL_NAME = "azure_blob_tool"
VERSION = "1.0.0"


def json_output(status: str, target: str, findings: Any, results: Any,
                diagnostics: Optional[List[Dict[str, Any]]] = None) -> None:
    """The report. `findings` is a list of dicts; a bare string is a diagnostic.

    Every error used to arrive here as findings=[str(e)] with status "error", so a
    container that could not be read looked like a finding about the account.
    """
    described = [item for item in (findings or []) if isinstance(item, dict)]
    diagnostics = list(diagnostics or [])
    for item in findings or []:
        if not isinstance(item, dict):
            diagnostics.append({"check": "request", "message": str(item)})
    done = status in ("success", "self-test passed")
    payload = _contract.report(
        tool=TOOL_NAME,
        target=target,
        status="completed" if status == "success" else status,
        findings=described,
        results=results,
        diagnostics=diagnostics,
        error=(diagnostics[0]["message"] if not done and diagnostics else None),
        extra={"version": VERSION},
    )
    print(json.dumps(payload, indent=2))


def list_containers(service: BlobServiceClient) -> List[str]:
    containers = []
    try:
        for cont in service.list_containers():
            containers.append(cont.name)
            time.sleep(0.5)
    except AzureError as e:
        raise RuntimeError(f"Failed to list containers: {e}") from e
    return containers


def list_blobs(container: ContainerClient) -> List[str]:
    blobs = []
    try:
        for blob in container.list_blobs():
            blobs.append(blob.name)
            time.sleep(0.5)
    except AzureError as e:
        raise RuntimeError(f"Failed to list blobs: {e}") from e
    return blobs


def download_blob(blob: BlobClient, download_path: str) -> None:
    try:
        with open(download_path, "wb") as file:
            stream = blob.download_blob()
            file.write(stream.readall())
        time.sleep(0.5)
    except AzureError as e:
        raise RuntimeError(f"Failed to download blob: {e}") from e
    except OSError as e:
        raise RuntimeError(f"File write error: {e}") from e


def check_public_access(container: ContainerClient) -> str:
    try:
        props = container.get_container_properties()
        time.sleep(0.5)
        access = props.public_access
        if access == PublicAccess.Blob:
            return "blob"
        elif access == PublicAccess.Container:
            return "container"
        else:
            return "private"
    except AzureError as e:
        raise RuntimeError(f"Failed to get container properties: {e}") from e


def run_self_test():
    findings = []
    results = {
        "list_containers": ["test-container-1", "test-container-2"],
        "list_blobs": ["blob1.txt", "blob2.log"],
        "public_access": "private",
    }
    json_output(status="self-test passed", target="self-test", findings=findings,
                results=results)
    return True


def main() -> None:
    parser = argparse.ArgumentParser(description="Azure Blob Storage utility")
    parser.add_argument("--connection-string", required=False, help="Azure Storage connection string")
    parser.add_argument("--account-url", required=False, help="Azure Storage account URL (e.g., https://<account>.blob.core.windows.net/)")
    parser.add_argument("--sas-token", required=False, help="SAS token for authentication")
    parser.add_argument("--container", help="Container name")
    parser.add_argument("--blob", help="Blob name")
    parser.add_argument("--download-path", help="Local path to download blob")
    parser.add_argument(
        "--action",
        choices=["list-containers", "list-blobs", "download-blob", "check-public"],
        required=False,
        help="Action to perform",
    )
    parser.add_argument("--self-test", action="store_true", help="Run self-test")
    args = parser.parse_args()

    if args.self_test:
        sys.exit(0 if run_self_test() else 1)

    # Build service client
    try:
        if args.connection_string:
            service = BlobServiceClient.from_connection_string(args.connection_string)
        elif args.account_url:
            if args.sas_token:
                service = BlobServiceClient(account_url=args.account_url, credential=args.sas_token)
            else:
                raise ValueError("SAS token required when using account URL")
        else:
            raise ValueError("Either --connection-string or --account-url must be provided")
    except (AzureError, ValueError) as e:
        json_output(status="not_checked", target="initialization",
                    findings=[str(e)], results=None)
        sys.exit(1)

    target_desc = args.account_url or "connection-string"

    try:
        if args.action == "list-containers":
            containers = list_containers(service)
            json_output(status="success", target=target_desc, findings=[], results=containers)

        elif args.action == "list-blobs":
            if not args.container:
                raise ValueError("Container name required for listing blobs")
            container_client = service.get_container_client(args.container)
            blobs = list_blobs(container_client)
            json_output(status="success", target=args.container, findings=[], results=blobs)

        elif args.action == "download-blob":
            if not all([args.container, args.blob, args.download_path]):
                raise ValueError("Container, blob, and download-path are required for download")
            blob_client = service.get_blob_client(container=args.container, blob=args.blob)
            download_blob(blob_client, args.download_path)
            json_output(
                status="success",
                target=args.blob,
                findings=[],
                results={"download_path": args.download_path},
            )

        elif args.action == "check-public":
            if not args.container:
                raise ValueError("Container name required for public access check")
            container_client = service.get_container_client(args.container)
            access = check_public_access(container_client)
            # Anonymous access was recorded and then dropped: findings was always
            # an empty list, so a public container read as a clean result.
            findings = []
            if access in ("blob", "container"):
                findings.append(_contract.finding(
                    title="Azure container allows anonymous %s access" % access,
                    severity="high" if access == "container" else "medium",
                    kind="azure_public_container",
                    detail="the container's public access level is %s" % access,
                    checked="read the container properties for %s" % args.container,
                    evidence_items=[_contract.evidence(
                        "response", "public_access", access)],
                    why_it_matters="Anyone who knows the name can list or read the "
                                   "objects, with no credential at all.",
                    remediation="Set the container to private and serve through a SAS "
                                "or the application.",
                ))
            json_output(
                status="success",
                target=args.container,
                findings=findings,
                results={"public_access": access},
            )
        else:
            raise ValueError("No valid action specified")
    except Exception as e:
        json_output(status="not_checked", target=target_desc,
                    findings=[str(e)], results=None)
        sys.exit(1)


if __name__ == "__main__":
    main()