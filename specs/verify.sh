#!/bin/sh
set -eu
DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
cd "$DIR"

check_pass() {
  cfg=$1; spec=$2
  out=$(everystate -json -config "$cfg" "$spec")
  printf "PASS  %-38s %s\n" "$cfg" "$out"
}

check_fail() {
  cfg=$1; spec=$2; expected_inv=$3
  set +e
  out=$(everystate -json -config "$cfg" "$spec")
  rc=$?
  set -e
  if [ "$rc" -ne 12 ]; then
    printf "UNEXPECTED rc=%d for %s: %s\n" "$rc" "$cfg" "$out" >&2
    exit 1
  fi
  case "$out" in
    *"\"name\":\"$expected_inv\""*)
      printf "FAIL* %-38s caught expected invariant %s (exit 12)\n" "$cfg" "$expected_inv"
      ;;
    *)
      printf "UNEXPECTED invariant for %s (wanted %s): %s\n" "$cfg" "$expected_inv" "$out" >&2
      exit 1
      ;;
  esac
}

echo "== Verifying artexpot-rs fixed designs =="
check_pass SessionServerFixed.cfg SessionServer.tla
check_pass CanaryHandshakeFixed.cfg CanaryHandshake.tla
check_pass TlsListenerFixed.cfg TlsListener.tla
check_pass ShieldPolicyFixed.cfg ShieldPolicy.tla
check_pass ShieldBudgetAndSessionFixed.cfg ShieldBudgetAndSession.tla
check_pass WafBlockSinkFixed.cfg WafBlockSink.tla
check_pass ShieldTrustAndNonceFixed.cfg ShieldTrustAndNonce.tla

echo ""
echo "== Reproducing upstream NebuSec/ArtexPot@45e6add bugs =="
check_fail SessionServerBuggy.cfg SessionServer.tla NoTempFileCollision
check_fail SessionServerBuggyDeliver.cfg SessionServer.tla NoSilentTaskLoss
check_fail CanaryHandshakeBuggy.cfg CanaryHandshake.tla NoZombieRegistration
check_fail CanaryHandshakeBuggyForce.cfg CanaryHandshake.tla NoLostForceRegister
check_fail TlsListenerBuggy.cfg TlsListener.tla HelloAcceptedAtMostOnce
check_fail TlsListenerBuggyClose.cfg TlsListener.tla NoWriteAfterClose

echo ""
echo "== Reproducing artexpot-shield failure modes =="
check_fail ShieldPolicyBuggyObserve.cfg ShieldPolicy.tla ObserveNeverActs
check_fail ShieldPolicyBuggyOneShotBlock.cfg ShieldPolicy.tla TrapRequiresDecoyLead
check_fail ShieldPolicyBuggyBadConfig.cfg ShieldPolicy.tla LastKnownGoodConfig
check_fail ShieldBudgetBuggyUnbounded.cfg ShieldBudgetAndSession.tla BoundedSessionCardinality
check_fail ShieldBudgetBuggyNonce.cfg ShieldBudgetAndSession.tla EdgeNonceAcceptedAtMostOnce
check_fail WafBlockSinkBuggyStaleBlock.cfg WafBlockSink.tla WafBlockBoundedTTL
check_fail WafBlockSinkBuggyFailClosed.cfg WafBlockSink.tla FailOpenOnAdapterOrWafFailure
check_fail ShieldTrustAndNonceBuggyBeacon.cfg ShieldTrustAndNonce.tla EdgeNonceNotEvictedByBeacon
check_fail ShieldTrustAndNonceBuggyObserve.cfg ShieldTrustAndNonce.tla ObserveNeverBlocksAuthz
check_fail ShieldTrustAndNonceBuggyS3Replay.cfg ShieldTrustAndNonce.tla S3BridgeReplayAndBindingSafe

echo ""
echo "All formal verification checks matched expected verdicts."
