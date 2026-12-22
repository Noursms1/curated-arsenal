#!/usr/bin/env python3
"""Dump the real route payloads for the visual pass.

Not a test of behaviour: it calls the app's own routes with the Intigriti API
stubbed, and writes the JSON the page would receive, so a browser can be shown
the renderer working on payloads the server actually produced.
"""
import json
import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "tests"))

from engine.keys import hash_key  # noqa: E402
from engine.engagements import EngagementStore  # noqa: E402
from engine import intigriti_api  # noqa: E402

TEST_KEY = "test-key-0123456789abcdefghijklmnop"
PAT = "pat-0123456789abcdef"
CREDENTIALS = {"X-Intigriti-Token": PAT, "X-Intigriti-Username": "nour"}
AUTH = {"X-Arsenal-Key": TEST_KEY}

tmp = tempfile.mkdtemp()
keys_path = os.path.join(tmp, "api_keys.json")
with open(keys_path, "w", encoding="utf-8") as handle:
    json.dump({"version": 1, "keys": [
        {"label": "visual", "sha256": hash_key(TEST_KEY),
         "created_at": "2026-12-15T12:00:00.000Z", "revoked": False}]}, handle)
engagements = os.path.join(tmp, "engagements")
os.makedirs(engagements, exist_ok=True)
with open(os.path.join(engagements, "acme.json"), "w", encoding="utf-8") as handle:
    json.dump({"program": "acme", "platform": "intigriti"}, handle)

from app import app  # noqa: E402
from engine.keys import KeyStore  # noqa: E402

app.config["ARSENAL_ENGAGEMENT_STORE"] = EngagementStore(engagements)
app.config["ARSENAL_KEY_STORE"] = KeyStore(keys_path)
app.config["TESTING"] = True

FIXTURE = json.load(open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                                      "tests", "fixtures", "intigriti", "program_detail.json")))


def big_program():
    """Thirty assets, the way a real estate looks: a long wildcard list, an API,
    a couple of IP ranges, mobile assets, and one row the program put out of scope.
    No published rate, so the gaps block has something to say."""
    payload = json.loads(json.dumps(FIXTURE))
    rows = []
    for index in range(14):
        rows.append({"id": "w%d" % index, "type": {"id": 7, "value": "Wildcard"},
                     "endpoint": "*.svc%d.acme.example" % index,
                     "tier": {"id": 3 if index % 3 else 4, "value": "Tier 2" if index % 3 else "Tier 1"},
                     "description": "service %d" % index, "requiredSkills": []})
    for index in range(6):
        rows.append({"id": "u%d" % index, "type": {"id": 1, "value": "Url"},
                     "endpoint": "https://api%d.acme.example/v%d" % (index, index + 1),
                     "tier": {"id": 3, "value": "Tier 2"}, "description": "", "requiredSkills": []})
    for index in range(4):
        rows.append({"id": "a%d" % index, "type": {"id": 2, "value": "Android"},
                     "endpoint": "com.acme.app%d" % index,
                     "tier": {"id": 3, "value": "Tier 2"}, "description": "Play Store", "requiredSkills": []})
    for index in range(2):
        rows.append({"id": "i%d" % index, "type": {"id": 4, "value": "IpRange"},
                     "endpoint": "203.0.113.%d/28" % (index * 16),
                     "tier": {"id": 3, "value": "Tier 2"}, "description": "", "requiredSkills": []})
    rows.append({"id": "old1", "type": {"id": 1, "value": "Url"},
                 "endpoint": "https://legacy.acme.example",
                 "tier": {"id": 5, "value": "Out Of Scope"},
                 "description": "retired in 2024, kept for reference", "requiredSkills": []})
    rows.append({"id": "old2", "type": {"id": 1, "value": "Url"},
                 "endpoint": "https://staging-old.acme.example",
                 "tier": {"id": 5, "value": "Out Of Scope"},
                 "description": "do not test", "requiredSkills": []})
    for index in range(4):
        rows.append({"id": "o%d" % index, "type": {"id": 6, "value": "Other"},
                     "endpoint": "ACME-Desktop %d" % (index + 1),
                     "tier": {"id": 2, "value": "Tier 3"}, "description": "binary", "requiredSkills": []})
    payload["domains"]["content"] = rows
    payload["domains"]["id"] = "1a2b3c4d-0000-4000-8000-0000000000aa"
    payload["rulesOfEngagement"]["content"]["testingRequirements"]["automatedTooling"] = None
    payload["rulesOfEngagement"]["content"]["testingRequirements"]["requestHeader"] = "X-Intigriti-Username: {Username}"
    return payload


FINDING = {
    "title": "IDOR on /v1/users exposes any customer record",
    "kind": "authorization_two_account",
    "asset": "https://api0.acme.example/v1",
    "endpoint": "https://api0.acme.example/v1/users/1002",
    "cvss_score": 8.1,
    "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
    "details": "Account A (id 1001) requesting /v1/users/1002 with its own session receives account "
               "B's full record. The response is 200 and carries B's marker email.",
    "impact": "Technical: any authenticated customer reads every other customer's record by changing "
              "one number. User: names, emails and addresses of the whole customer base.",
    "remediation": "Resolve the record through the session's own account, or load it and then "
                   "authorize the loaded object.",
    "testing_ip": "203.0.113.9",
    "evidence": [{"kind": "response", "label": "A's session reading B's record",
                  "excerpt": "HTTP/1.1 200 OK ... {\"id\":1002,\"email\":\"b@acme.example\"}"}],
}
ANSWERS = {"directly_discovered": True, "tested_on_target": True, "understood": True,
           "ai_used": True,
           "ai_disclosure": "Two test accounts and a hand comparison of the responses; an assistant "
                            "helped tighten the write-up and every step was re-run by hand."}

payloads = {}
record = intigriti_api.parse_program(big_program(), fetched_at="2026-12-22T09:00:00Z")
intigriti_api.fetch_program = lambda program_id, pat, timeout=15: record

with app.test_client() as client:
    card = client.get("/api/intigriti/programs/acme", headers=dict(AUTH, **CREDENTIALS))
    assert card.status_code == 200, card.get_data(as_text=True)
    payloads["card"] = card.get_json()["result"]

    ready = client.post("/api/intigriti/submission",
                        json={"program_id": "acme", "finding": FINDING, "ai_use": ANSWERS},
                        headers=dict(AUTH, **CREDENTIALS))
    assert ready.status_code == 200, ready.get_data(as_text=True)
    payloads["ready"] = ready.get_json()["result"]

    bad = dict(FINDING, asset="https://legacy.acme.example",
               endpoint="https://legacy.acme.example/admin", evidence=[],
               severity="critical")
    refused = client.post("/api/intigriti/submission",
                          json={"program_id": "acme", "finding": bad, "ai_use": None},
                          headers=dict(AUTH, **CREDENTIALS))
    assert refused.status_code == 200, refused.get_data(as_text=True)
    payloads["refused"] = refused.get_json()["result"]

    # Ten things wrong at once, to see what the page does when a finding trips
    # more checks than a reader will scroll: the server orders them, the page
    # shows three and counts the rest.
    many = dict(FINDING, title="", asset="https://legacy.acme.example",
                endpoint="https://legacy.acme.example/admin", evidence=[],
                details="", impact="", remediation="", cvss_score=9.8, severity="critical",
                poc="https://pastebin.com/raw/abc123")
    crowded = client.post("/api/intigriti/submission",
                          json={"program_id": "acme", "finding": many, "ai_use": None},
                          headers=dict(AUTH, **CREDENTIALS))
    assert crowded.status_code == 200, crowded.get_data(as_text=True)
    payloads["refused_many"] = crowded.get_json()["result"]

programs = {"result": {"programs": [{"handle": "acme", "name": "Acme Corporation", "id": record.program_id}],
                       "count": 1, "source": "intigriti_researcher_api"}}
payloads["programs"] = programs
payloads["finding"] = FINDING
payloads["answers"] = ANSWERS

out = sys.argv[1] if len(sys.argv) > 1 else "/tmp/payloads.json"
with open(out, "w", encoding="utf-8") as handle:
    json.dump(payloads, handle, indent=1)
print("wrote", out, "assets:", payloads["card"]["manifest"]["assets"]["count"],
      "gaps:", len(payloads["card"]["manifest"]["gaps"]),
      "refused problems:", len(payloads["refused"]["problems"]),
      "refused_many problems:", len(payloads["refused_many"]["problems"]))
