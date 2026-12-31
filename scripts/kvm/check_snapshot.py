"""Check the live control API over the guest's Unix socket, including LKG restore."""

import http.client
import json
import socket
import sys
import time
import urllib.request
from pathlib import Path


def rpc(method, message):
    # Use the guest's UDS and the same Connect JSON surface as a real controller.
    conn = http.client.HTTPConnection("localhost", timeout=5)
    try:
        conn.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        conn.sock.settimeout(5)
        conn.sock.connect("/tmp/tw-e2e/tw.sock")
        conn.request(
            "POST",
            "/thunderwall.engine.v1.FirewallControl/" + method,
            json.dumps(message),
            {
                "Content-Type": "application/json",
                "Connect-Protocol-Version": "1",
                "Authorization": "Bearer test-rpc-token",
            },
        )
        response = conn.getresponse()
        body = response.read()
        assert response.status == 200, (method, response.status, body)
        return json.loads(body)
    finally:
        conn.close()


def wait_for_installation(count, generation):
    # The coordinator and worker counters are sampled asynchronously.
    deadline = time.monotonic() + 4
    while True:
        status = rpc("GetEngineStatus", {})
        workers = status.get("workers", [])
        if (
            len(workers) == count
            and int(status.get("snapshotGeneration", 0)) == generation
            and all(int(w.get("snapshotGeneration", 0)) == generation for w in workers)
            and "flowStats" in status
        ):
            assert not status.get("degraded"), status
            return status
        assert time.monotonic() < deadline, status
        time.sleep(0.05)


def fragments():
    applied = rpc("ApplyRuleSet", {"version": "two-queues"})
    assert applied["accepted"] and not applied.get("warnings"), applied
    status = wait_for_installation(2, 1)
    workers = {int(w.get("workerId", 0)): w for w in status["workers"]}

    def totals(key):
        return tuple(int(workers[i].get(key, 0)) for i in (0, 1))

    # Three requests and three replies, each split into three fragments.
    # Only the first request fragments arrive on queue 1. Queue 0 submits
    # all six reassembled datagrams as 18 frames, exactly once.
    assert totals("rxPackets") == (15, 3), workers
    assert totals("txPackets") == (18, 0), workers
    assert totals("fragmentsBuffered") == (12, 0), workers
    for key in ("fragmentDrops", "txErrors", "dropPackets"):
        assert totals(key) == (0, 0), workers
    print("S2_CROSS_QUEUE_OK rx=15,3 tx=18,0 buffered=12 drops=0 installed=2")


def publish():
    preview = rpc("ApplyRuleSet", {"version": "preview", "dryRun": True})
    assert preview["accepted"] and not preview.get("generation"), preview
    applied = rpc(
        "ApplyRuleSet",
        {
            "version": "guest-v1",
            "rules": [
                {
                    "id": "guest-udp",
                    "priority": 1,
                    "ipProtos": [17],
                    "dstPorts": [{"start": 18220, "end": 18220}],
                    "action": "ACTION_DROP",
                    "mode": "RULE_MODE_ENFORCE",
                }
            ],
        },
    )
    assert applied["accepted"] and int(applied["generation"]) == 1, applied
    assert not applied.get("warnings"), applied
    live = rpc(
        "PatchDataSet",
        {
            "setId": "domain_deny",
            "kind": "DATA_SET_KIND_DOMAIN",
            "upserts": [{"key": "blocked.example."}, {"key": "BLOCKED.EXAMPLE"}],
        },
    )
    assert live["accepted"] and int(live["revision"]) == 1, live
    assert not live.get("warnings"), live
    assert Path("/tmp/tw-e2e/lkg/policy.lkg").stat().st_size > 0
    assert Path("/tmp/tw-e2e/lkg/datasets.lkg").stat().st_size > 0
    networks = {"setId": "stage0_deny", "kind": "DATA_SET_KIND_CIDR"}
    stale = rpc("PatchDataSet", dict(networks, expectedBaseRevision="9"))
    assert not stale.get("accepted") and "NEED_FULL_SYNC" in stale["errorDetail"], stale
    bad = rpc("PatchDataSet", dict(networks, deletes=["not-a-prefix"]))
    assert not bad.get("accepted") and int(bad["revision"]) == 1, bad
    masked = rpc(
        "PatchDataSet",
        dict(networks, upserts=[{"key": "192.0.2.0/24", "tagBits": "4"}]),
    )
    assert not masked.get("accepted") and int(masked["revision"]) == 1, masked
    inserted = rpc(
        "PatchDataSet",
        dict(
            networks,
            expectedBaseRevision="1",
            upserts=[
                {"key": "192.0.2.7/24"},
                {"key": "2001:db8::7/64"},
            ],
        ),
    )
    assert inserted["accepted"] and int(inserted["appliedUpserts"]) == 2, inserted
    cleared = rpc("PatchDataSet", dict(networks, replaceAll=True))
    assert cleared["accepted"] and int(cleared["appliedDeletes"]) == 2, cleared

    status = wait_for_installation(1, 2)
    assert (
        int(status["datasetRevision"]) == 3 and int(status["policyGeneration"]) == 1
    ), status
    assert status["activePolicyVersion"] == "guest-v1", status
    with urllib.request.urlopen(
        "http://127.0.0.1:19100/metrics", timeout=3
    ) as response:
        metrics = response.read().decode().splitlines()
    assert "thunderwall_snapshot_generation 2" in metrics
    assert 'thunderwall_worker_snapshot_generation{worker_id="0"} 2' in metrics
    assert "thunderwall_dataset_revision 3" in metrics
    print("S3_SNAPSHOT_OK policy=1 revision=3 generation=2 worker=2 stage0_removed=2")


def restored():
    status = rpc("GetEngineStatus", {})
    assert status["activePolicyVersion"] == "guest-v1", status
    for key in ["policyGeneration", "datasetRevision", "snapshotGeneration"]:
        assert int(status.get(key, 0)) == 0, status
    cleared = rpc(
        "PatchDataSet",
        {
            "setId": "domain_deny",
            "kind": "DATA_SET_KIND_DOMAIN",
            "deletes": ["Blocked.example."],
        },
    )
    assert cleared["accepted"] and int(cleared["revision"]) == 1, cleared
    assert int(cleared["appliedDeletes"]) == 1 and not cleared.get("warnings"), cleared
    print("S3_LKG_RESTORE_OK policy=guest-v1 recovered_domains=1")


def external_nft():
    applied = rpc("ApplyRuleSet", {"version": "nfq-v1", "evictExisting": True})
    assert applied["accepted"] and any(
        "0xa0000002" in message for message in applied["warnings"]
    ), applied
    # A manual synchronization notice does not put the publisher into retry.
    next_update = rpc("ApplyRuleSet", {"version": "nfq-v2"})
    assert next_update["accepted"] and int(next_update["generation"]) == 2, next_update
    assert not next_update.get("warnings"), next_update
    print("S6_EXTERNAL_NFT_OK mark=0xa0000002 next_policy=2")


if __name__ == "__main__":
    {
        "fragments": fragments,
        "publish": publish,
        "restored": restored,
        "external-nft": external_nft,
    }[sys.argv[1]]()
