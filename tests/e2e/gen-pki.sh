#!/bin/sh
# Generate the per-run test PKI into the directory $1 on the host: a CA
# certificate (ca.crt) and a certificate and key (server.crt, server.key)
# for the network aliases of the servers, the other arguments; a
# certificate and key of a TLS client (client.crt, client.key); and, for
# the Concealed authentication scheme and the message protection scenarios, a
# key of each algorithm in DER (concealed-<name>.key.der, PKCS #8, and concealed-<name>.pub.der,
# SPKI). The harness copies them into a Docker volume of the run; the keys
# are never committed.
set -eu
cd "$1"
shift
names=
for name in "$@"; do names="${names:+$names,}DNS:$name"; done
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
  -keyout ca.key -out ca.crt -days 2 -subj '/CN=whitetext-e2e CA' \
  -addext basicConstraints=critical,CA:TRUE \
  -addext keyUsage=critical,keyCertSign 2>/dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
  -keyout server.key -out server.csr -subj '/CN=server' 2>/dev/null
printf '%s\n' "subjectAltName=$names" 'extendedKeyUsage=serverAuth' \
  > server.ext
openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial \
  -days 2 -out server.crt -extfile server.ext 2>/dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
  -keyout client.key -out client.csr -subj '/CN=whitetext-e2e client' 2>/dev/null
printf '%s\n' 'extendedKeyUsage=clientAuth' > client.ext
openssl x509 -req -in client.csr -CA ca.crt -CAkey ca.key -CAserial ca.srl \
  -days 2 -out client.crt -extfile client.ext 2>/dev/null
for name in ed25519 p256 rsa-pss; do
  case $name in
    ed25519) set -- -algorithm ED25519 ;;
    p256) set -- -algorithm EC -pkeyopt ec_paramgen_curve:P-256 ;;
    rsa-pss) set -- -algorithm RSA -pkeyopt rsa_keygen_bits:2048 ;;
  esac
  openssl genpkey "$@" -out concealed.pem 2>/dev/null
  openssl pkcs8 -topk8 -nocrypt -in concealed.pem -outform DER \
    -out "concealed-$name.key.der"
  openssl pkey -in concealed.pem -pubout -outform DER \
    -out "concealed-$name.pub.der"
done
rm -f ca.key ca.srl server.csr server.ext client.csr client.ext concealed.pem
# Readable by the unprivileged worker processes of the peer servers.
chmod 0644 ca.crt server.crt server.key client.crt client.key concealed-*.der
