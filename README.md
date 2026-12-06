# toit-cert-service

Shared zero-dependency Toit inter-container IPC service contract and client (`system.services`) for retrieving and watching LAN HTTPS certificates across separate Toit containers.

Implemented by both [toit-cert-client](https://github.com/close2/toit-cert-client) and [toit-acme](https://github.com/close2/toit-acme).

## Consumer Container Usage
```toit
import cert-service show CertificateServiceClient

cert-client := (CertificateServiceClient).open --timeout=(Duration --s=30)
info := cert-client.get-certificate --wait=true
tls-cert := info.to-tls-certificate
```
