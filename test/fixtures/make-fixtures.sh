#!/bin/sh
# Regenerates the THROWAWAY test certificates used by test/integration.test.js.
# They are self-signed, only valid for 127.0.0.1, and protect nothing.
set -e
cd "$(dirname "$0")"

# 1. valid for 20 years, matches 127.0.0.1
openssl req -x509 -newkey rsa:2048 -nodes -keyout valid.key -out valid.crt -days 7300 \
  -subj "/O=SecureScan Test/CN=127.0.0.1" -addext "subjectAltName=IP:127.0.0.1"

# 2. valid dates but for a DIFFERENT host name (host name mismatch)
openssl req -x509 -newkey rsa:2048 -nodes -keyout wronghost.key -out wronghost.crt -days 7300 \
  -subj "/O=SecureScan Test/CN=other.example" -addext "subjectAltName=DNS:other.example"

# 3. already EXPIRED (valid only for one day in January 2020)
rm -rf ca-tmp && mkdir ca-tmp && : > ca-tmp/index.txt && echo 01 > ca-tmp/serial
cat > ca-tmp/ca.cnf <<CNF
[ca]
default_ca = CA_default
[CA_default]
database = ca-tmp/index.txt
new_certs_dir = ca-tmp
serial = ca-tmp/serial
default_md = sha256
policy = policy_any
unique_subject = no
copy_extensions = copy
[policy_any]
commonName = supplied
organizationName = optional
CNF
openssl req -new -newkey rsa:2048 -nodes -keyout expired.key -out ca-tmp/expired.csr \
  -subj "/O=SecureScan Test/CN=127.0.0.1" -addext "subjectAltName=IP:127.0.0.1"
openssl ca -batch -selfsign -config ca-tmp/ca.cnf -keyfile expired.key -in ca-tmp/expired.csr \
  -out expired.crt -startdate 20200101000000Z -enddate 20200102000000Z -notext
rm -rf ca-tmp
