// Copyright (C) 2026 Contributors.
// Use of this source code is governed by an MIT-style license that can be
// found in the LICENSE file.

import monitor
import net.x509
import system.containers
import system.services
import tls

/**
Service selector implemented by both `toit-cert-client` and `toit-acme` daemon containers.
*/
CERT-SERVICE-SELECTOR ::= services.ServiceSelector
    --uuid="7e4c9a12-5b8d-4f30-9c1e-2a6d8f0b4e51"
    --major=1
    --minor=0

/**
RPC procedure indices for $CERT-SERVICE-SELECTOR.
*/
class CertServiceRpc:
  static GET-CERTIFICATE-INDEX ::= 0
  static GET-HOSTNAME-INDEX    ::= 1
  static SYNC-NOW-INDEX        ::= 2
  static FORCE-RENEW-INDEX     ::= 3
  static CONFIGURE-INDEX       ::= 4
  static WATCH-INDEX           ::= 5

/**
Certificate bundle and metadata transferred across the Toit IPC boundary.
*/
class CertificateInfo:
  hostname/string
  cert-pem/string
  key-pem/string
  expires-at/int
  wildcard/bool
  ip/string

  constructor
      --.hostname
      --.cert-pem
      --.key-pem
      --.expires-at
      --.wildcard
      --.ip:

  /**
  Converts this bundle into a $tls.Certificate ready for $tls.Socket.server or `http.Server.tls`.
  */
  to-tls-certificate -> tls.Certificate:
    parsed := x509.Certificate.parse cert-pem
    return tls.Certificate parsed key-pem

  to-map -> Map:
    return {
      "hostname": hostname,
      "cert_pem": cert-pem,
      "key_pem": key-pem,
      "expires_at": expires-at,
      "wildcard": wildcard,
      "ip": ip,
    }

  static from-map data/Map -> CertificateInfo:
    return CertificateInfo
        --hostname=data["hostname"]
        --cert-pem=data["cert_pem"]
        --key-pem=data["key_pem"]
        --expires-at=data["expires_at"]
        --wildcard=data["wildcard"]
        --ip=data["ip"]

  equals-content other/CertificateInfo -> bool:
    return hostname == other.hostname
        and cert-pem == other.cert-pem
        and key-pem == other.key-pem
        and expires-at == other.expires-at
        and wildcard == other.wildcard
        and ip == other.ip

/**
Subscription proxy receiving push notifications when a certificate is renewed or updated.
*/
class CertificateSubscription extends services.ServiceResourceProxy:
  channel_/monitor.Channel ::= monitor.Channel 4
  on-updated_/Lambda?

  constructor client/CertificateServiceClient handle/int --on-updated/Lambda?=null:
    on-updated_ = on-updated
    super client handle

  /**
  Blocks until the next updated $CertificateInfo arrives.
  */
  receive -> CertificateInfo:
    return channel_.receive as CertificateInfo

  on-notified_ notification/any -> none:
    info := CertificateInfo.from-map (notification as Map)
    if channel_.size >= 4:
      // Drop oldest buffered update if consumer falls behind.
      catch: channel_.receive
    channel_.send info
    if on-updated_:
      cb := on-updated_
      task:: catch --trace: cb.call info

  close -> none:
    (client_ as CertificateServiceClient).remove-subscription_ this
    super

/**
IPC client for consumer containers to retrieve and watch the device's HTTPS certificate.
*/
class CertificateServiceClient extends services.ServiceClient:
  static SELECTOR ::= CERT-SERVICE-SELECTOR
  subscriptions_/List ::= []

  constructor selector/services.ServiceSelector=SELECTOR:
    assert: selector.matches SELECTOR
    super selector

  open -> CertificateServiceClient:
    return (super) as CertificateServiceClient

  open --timeout/Duration? -> CertificateServiceClient:
    return (super --timeout=timeout) as CertificateServiceClient

  open --timeout/Duration?=null [--if-absent] -> any:
    return super --timeout=timeout --if-absent=if-absent

  /**
  Returns the current $CertificateInfo, optionally waiting until initial provisioning finishes.
  */
  get-certificate --wait/bool=true -> CertificateInfo?:
    raw := invoke_ CertServiceRpc.GET-CERTIFICATE-INDEX [wait]
    if not raw: return null
    return CertificateInfo.from-map (raw as Map)

  /**
  Returns the provisioned hostname, or null if not yet available.
  */
  get-hostname -> string?:
    raw := invoke_ CertServiceRpc.GET-HOSTNAME-INDEX null
    if not raw: return null
    return raw as string

  /**
  Triggers an immediate IP/expiry sync in the certificate daemon and returns the resulting $CertificateInfo.
  */
  sync-now -> CertificateInfo:
    raw := invoke_ CertServiceRpc.SYNC-NOW-INDEX null
    return CertificateInfo.from-map (raw as Map)

  /**
  Forces certificate renewal in the daemon and returns the new $CertificateInfo.
  */
  force-renew -> CertificateInfo:
    raw := invoke_ CertServiceRpc.FORCE-RENEW-INDEX null
    return CertificateInfo.from-map (raw as Map)

  /**
  Provisions or updates configuration on the certificate daemon and wakes its sync loop.
  */
  configure config/Map -> none:
    invoke_ CertServiceRpc.CONFIGURE-INDEX config

  /**
  Subscribes to push notifications whenever the certificate or hostname/IP updates.
  */
  watch --on-updated/Lambda?=null -> CertificateSubscription:
    handle := (invoke_ CertServiceRpc.WATCH-INDEX null) as int
    sub := CertificateSubscription this handle --on-updated=on-updated
    subscriptions_.add sub
    return sub

  remove-subscription_ sub/CertificateSubscription -> none:
    subscriptions_.remove sub

  close -> none:
    subscriptions_.copy.do: | sub/CertificateSubscription | sub.close
    super

class WatcherResource_ extends services.ServiceResource:
  provider-base_/CertificateServiceProviderBase

  constructor .provider-base_ client/int:
    super provider-base_ client --notifiable

  on-closed -> none:
    provider-base_.remove-watcher_ this

/**
Shared base class for background certificate daemon containers (`toit-cert-client` and `toit-acme`).
*/
abstract class CertificateServiceProviderBase extends services.ServiceProvider
    implements services.ServiceHandler:
  current_/CertificateInfo? := null
  ready-signal_/monitor.Signal ::= monitor.Signal
  wake-signal_/monitor.Signal ::= monitor.Signal
  sync-mutex_/monitor.Mutex ::= monitor.Mutex
  watchers_/List ::= []
  installed_/bool := false
  closed_/bool := false
  woken_/bool := false

  constructor name/string --major/int=1 --minor/int=0 --patch/int=0 --tags/List?=null:
    super name --major=major --minor=minor --patch=patch --tags=tags
    provides CERT-SERVICE-SELECTOR --handler=this

  /** Loads cached certificate from persistent storage at startup, if present. */
  abstract load-initial -> CertificateInfo?

  /** Returns whether enough configuration is stored to run sync/issuance. */
  abstract is-configured -> bool

  /** Persists configuration passed via $CertificateServiceClient.configure. */
  abstract apply-config config/Map -> none

  /** Performs IP/expiry check and renewal if needed. */
  abstract perform-sync --force-renew/bool=false -> CertificateInfo

  /** Returns the current cached certificate without blocking. */
  current-certificate -> CertificateInfo?:
    return current_

  install -> none:
    if installed_: return
    super
    installed_ = true

  uninstall --wait/bool=false -> none:
    if not installed_: return
    installed_ = false
    super --wait=wait

  /**
  Runs the daemon loop: installs the service, loads cached state, and periodically
  syncs IP/expiry with exponential backoff on transient failures.
  */
  run-daemon --check-interval/Duration=(Duration --m=10) -> none:
    install
    initial := load-initial
    if initial:
      current_ = initial
      ready-signal_.raise

    failures := 0
    while not closed_:
      // Reset the flag before looking at the configuration, so that a wake-up
      // that arrives from here on isn't lost.
      woken_ = false
      if not is-configured:
        set-background-state_ true
        wake-signal_.wait: closed_ or woken_
        continue

      set-background-state_ false
      err := catch --trace:
        trigger-sync_ --force-renew=false
      if err:
        failures++
        backoff-s := min (30 * 60) (5 << (min failures 9))
        sleep-dur := Duration --s=backoff-s
        if sleep-dur > check-interval: sleep-dur = check-interval
        sleep-until-wake_ sleep-dur
      else:
        failures = 0
        sleep-until-wake_ check-interval

  /**
  Stops the daemon loop and uninstalls the service.
  */
  stop --wait/bool=false -> none:
    closed_ = true
    woken_ = true
    ready-signal_.raise
    wake-signal_.raise
    watchers_.copy.do: | w/WatcherResource_ | w.close
    uninstall --wait=wait

  /**
  Wakes the daemon loop immediately (e.g. after external configuration changes).
  */
  wake -> none:
    woken_ = true
    wake-signal_.raise

  handle index/int arguments/any --gid/int --client/int -> any:
    if index == CertServiceRpc.GET-CERTIFICATE-INDEX:
      wait := (arguments as List)[0] as bool
      if wait and not current_ and not closed_:
        ready-signal_.wait: current_ != null or closed_
      return current_ ? current_.to-map : null
    if index == CertServiceRpc.GET-HOSTNAME-INDEX:
      return current_ ? current_.hostname : null
    if index == CertServiceRpc.SYNC-NOW-INDEX:
      return (trigger-sync_ --force-renew=false).to-map
    if index == CertServiceRpc.FORCE-RENEW-INDEX:
      return (trigger-sync_ --force-renew=true).to-map
    if index == CertServiceRpc.CONFIGURE-INDEX:
      apply-config (arguments as Map)
      wake
      return null
    if index == CertServiceRpc.WATCH-INDEX:
      watcher := WatcherResource_ this client
      watchers_.add watcher
      return watcher
    throw "UNSUPPORTED_RPC_INDEX: $index"

  trigger-sync_ --force-renew/bool -> CertificateInfo:
    sync-mutex_.do:
      updated := perform-sync --force-renew=force-renew
      changed := current_ == null or (not current_.equals-content updated)
      current_ = updated
      ready-signal_.raise
      if changed:
        notify-watchers_ updated
      return updated
    unreachable

  notify-watchers_ info/CertificateInfo -> none:
    payload := info.to-map
    watchers_.copy.do: | watcher/WatcherResource_ |
      if not watcher.is-closed:
        catch --trace: watcher.notify_ payload

  remove-watcher_ watcher/WatcherResource_ -> none:
    watchers_.remove watcher

  sleep-until-wake_ duration/Duration -> none:
    set-background-state_ true
    catch --unwind=(: it != DEADLINE-EXCEEDED-ERROR):
      with-timeout duration:
        wake-signal_.wait: closed_ or woken_

  set-background-state_ is-background/bool -> none:
    // Ignored when running outside a Jaguar/container environment (e.g. host tests).
    catch: containers.notify-background-state-changed is-background
