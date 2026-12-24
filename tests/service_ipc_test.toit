// Tests for `cert-service` IPC contract: same-process and cross-process (`spawn`) RPC,
// `--wait` blocking until configured, `configure` wakeup, `sync-now`, `force-renew`, and `watch`.

import cert-service show CertificateInfo CertificateServiceClient CertificateServiceProviderBase
import expect show *
import monitor

class MockCertProvider extends CertificateServiceProviderBase:
  configured_/bool := false
  counter_/int := 0
  initial_/CertificateInfo?

  constructor --.initial_=null --configured/bool=false:
    configured_ = configured
    super "mock-cert-service"

  load-initial -> CertificateInfo?:
    return initial_

  is-configured -> bool:
    return configured_

  apply-config config/Map -> none:
    if config.contains "ready":
      configured_ = config["ready"] as bool

  perform-sync --force-renew/bool=false -> CertificateInfo:
    counter_++
    return CertificateInfo
        --hostname="mock-$(counter_).iot.hexe.monster"
        --cert-pem="CERT-$counter_-$(force-renew)"
        --key-pem="KEY-$counter_"
        --expires-at=(2_000_000_000 + counter_)
        --wildcard=force-renew
        --ip="192.168.1.$counter_"

main:
  test-unconfigured-wait-and-watch
  test-cross-process-rpc
  test-configure-during-sync
  print "service_ipc_test passed!"

test-unconfigured-wait-and-watch:
  provider := MockCertProvider --configured=false
  task:: provider.run-daemon --check-interval=(Duration --s=60)

  // Allow provider to install before opening client.
  sleep --ms=50
  client := (CertificateServiceClient).open
  try:
    expect-null (client.get-certificate --wait=false)
    expect-null client.get-hostname

    sub := client.watch

    // Configure from client in a parallel task while main task blocks on `--wait=true`.
    task::
      sleep --ms=50
      client.configure { "ready": true }

    first := client.get-certificate --wait=true
    expect-not-null first
    expect-equals "mock-1.iot.hexe.monster" first.hostname

    notified1 := sub.receive
    expect-equals first.cert-pem notified1.cert-pem

    renewed := client.force-renew
    expect-equals true renewed.wildcard
    expect-equals "mock-2.iot.hexe.monster" renewed.hostname

    notified2 := sub.receive
    expect-equals renewed.cert-pem notified2.cert-pem
    sub.close
  finally:
    client.close
    provider.stop --wait

test-cross-process-rpc:
  provider := MockCertProvider --configured=true
  task:: provider.run-daemon --check-interval=(Duration --s=60)
  sleep --ms=50

  main-client := (CertificateServiceClient).open
  sub := main-client.watch

  // Spawn an isolated Toit process (captures no shared objects) that connects
  // via CertificateServiceClient RPC and triggers sync-now.
  spawn::
    remote := (CertificateServiceClient).open
    try:
      info := remote.get-certificate --wait=true
      expect-not-null info
      expect-equals "mock-1.iot.hexe.monster" info.hostname
      synced := remote.sync-now
      expect-equals "mock-2.iot.hexe.monster" synced.hostname
    finally:
      remote.close

  // Main process observes the renewal pushed by the remote process's RPC call.
  first := sub.receive
  if first.hostname == "mock-1.iot.hexe.monster":
    second := sub.receive
    expect-equals "mock-2.iot.hexe.monster" second.hostname
  else:
    expect-equals "mock-2.iot.hexe.monster" first.hostname

  sub.close
  main-client.close
  provider.stop --wait

/** A provider whose first sync is slow, so that $apply-config is called while it runs. */
class SlowCertProvider extends MockCertProvider:
  syncing/monitor.Latch := monitor.Latch
  second-sync/monitor.Latch := monitor.Latch

  constructor:
    super --configured

  perform-sync --force-renew/bool=false -> CertificateInfo:
    if not syncing.has-value:
      syncing.set true
      sleep --ms=100
    else if not second-sync.has-value:
      second-sync.set true
    return super --force-renew=force-renew

test-configure-during-sync:
  provider := SlowCertProvider
  task:: provider.run-daemon --check-interval=(Duration --s=60)
  provider.syncing.get
  client := (CertificateServiceClient).open
  try:
    // The new configuration must be used without waiting for the next check.
    client.configure { "ready": true }
    with-timeout --ms=2_000: provider.second-sync.get
  finally:
    client.close
    provider.stop --wait
