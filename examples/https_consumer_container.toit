// Example consumer container using `toit-cert-service`.
// Notice this container does NOT import `http.Client`, `toit-cert-roots`,
// `cert-client`, or `acme` — it only depends on `cert-service` and `http.Server.tls`.

import cert-service show CertificateInfo CertificateServiceClient
import http
import net

main:
  network := net.open
  cert-client := (CertificateServiceClient).open --timeout=(Duration --s=30)
  info := cert-client.get-certificate --wait=true

  tcp-socket := network.tcp-listen 443
  server := start-server_ tcp-socket info

  // Hot-reload HTTPS server whenever the certificate daemon renews or updates the cert.
  sub := cert-client.watch --on-updated=:: | updated/CertificateInfo |
    print "Certificate updated for $updated.hostname — reloading TLS server"
    server.close
    server = start-server_ tcp-socket updated

start-server_ tcp-socket info/CertificateInfo -> http.Server:
  server := http.Server.tls --max-tasks=4 --certificate=info.to-tls-certificate
  task::
    catch --trace:
      server.listen tcp-socket:: | req/http.RequestIncoming writer/http.ResponseWriter |
        writer.headers.set "Content-Type" "text/plain"
        writer.out.write "Hello from $info.hostname\n"
        writer.close
  return server
