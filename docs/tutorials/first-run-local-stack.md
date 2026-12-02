# First Run: Local Deception Stack and Verification

In this tutorial, you will launch the local `artexpot-rs` stack on loopback, watch `artexpot-shield` respond safely to a probe in `observe` mode, trigger a cross-protocol S3 decoy canary escalation in `enforce` mode, and run the built-in self-tests and TLA+ verification checks.

## Prerequisites

Confirm you have Git, Docker with Docker Compose v2 (`docker compose version`), and `curl` installed.

## Step 1: Clone the Repository and Start the Stack

Clone `artexpot-rs` and start all services locally:

```sh
git clone https://github.com/ericjuta/artexpot-rs.git
cd artexpot-rs
docker compose up -d --build
```

Check container status until all four runtime services (`artexpot-server`, `artexpot-shield`, `artexpot-s3`, `artexpot-listener`) report `healthy`:

```sh
docker compose ps
```

Everything binds to `127.0.0.1` by default, keeping the lab strictly local.

## Step 2: Confirm Observe Mode on artexpot-shield

Inspect the initialized Shield state using `artexpot-ctl`:

```sh
docker compose --profile operator run --rm artexpot-ctl shield status
```

You will see `"mode": "observe"`, `"paused": false`, and `"canary_key_present": true`.

Send a probe for `/.env` to the local Shield edge port (`18070`):

```sh
curl -i http://127.0.0.1:18070/.env
```

Notice the response returns `404 Not Found` with `x-shield-decision: observe-404` and `x-robots-tag: noindex, nofollow`. Because Shield starts in `observe` mode, it records telemetry without serving decoys or blocking traffic.

Verify the `ext_authz` check endpoint still allows traffic from the same peer:

```sh
curl -i http://127.0.0.1:18070/internal/shield/check
```

You will receive `200 OK` with `x-shield-decision: allow`.

## Step 3: Trigger a Decoy Probe and S3 Canary Escalation

Switch Shield into `enforce` mode:

```sh
docker compose --profile operator run --rm artexpot-ctl shield mode enforce
```

Send a probe for `/.env` directly to `artexpot-shield` on port `18070` so both `artexpot-shield` and `artexpot-s3` observe the same local peer IP:

```sh
curl -i http://127.0.0.1:18070/.env
```

This time Shield returns `200 OK` with `x-shield-decision: decoy-200` and a synthetic `.env` body containing an `AWS_ACCESS_KEY_ID` starting with `AKIA`.

Save that `AKIA...` access key into a shell variable and replay it against `artexpot-s3` on port `18090`:

```sh
ACCESS_KEY="<paste AKIA... value from the /.env response>"

curl -i \
  -H "Authorization: AWS4-HMAC-SHA256 Credential=${ACCESS_KEY}/20261201/us-east-1/s3/aws4_request, SignedHeaders=host, Signature=0000" \
  http://127.0.0.1:18090/backups/2026/manifest.txt
```

`artexpot-s3` verifies the minted key and sends a signed internal notification to `artexpot-shield` on port `18071`. Confirm the `ext_authz` check endpoint now blocks the escalated peer:

```sh
curl -i http://127.0.0.1:18070/internal/shield/check
```

You will receive `403 Forbidden` with `x-shield-decision: block`.

Inspect Shield status and recent activity to see the recorded escalation and bounded block:

```sh
docker compose --profile operator run --rm artexpot-ctl shield status
docker compose --profile operator run --rm artexpot-ctl shield activity --limit 10
```

You will see `active_block_count` rise to `1` and an S3 canary escalation event in the activity log.

Clear the active local block and return Shield to observe mode:

```sh
docker compose --profile operator run --rm artexpot-ctl shield mode off
docker compose --profile operator run --rm artexpot-ctl shield mode observe
```

## Step 4: Run the Built-In Self-Tests

Run both isolated self-tests via the operator container:

```sh
docker compose --profile operator run --rm artexpot-ctl selftest
docker compose --profile operator run --rm artexpot-ctl shield selftest
```

Both commands exit `0` and print JSON confirming handshake, replay rejection, and Shield state checks passed.

## Step 5: Run Formal Model Verification (When everystate Is Installed)

Run the TLA+ verification script from the repository root:

```sh
sh specs/verify.sh
```

Wait for all 23 checks across the 7 TLA+ models to finish and confirm the final line prints `All formal verification checks matched expected verdicts.`

## Step 6: Shut Down the Lab Stack

Stop the containers and remove the local volumes:

```sh
docker compose down -v
```

You now have a verified end-to-end run of `artexpot-rs` and `artexpot-shield` from scratch.
