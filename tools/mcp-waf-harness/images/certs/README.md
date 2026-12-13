# Extra CA certificates for image builds

Leave this folder empty unless `npm install` fails during `scripts/up.sh --build`
with `SELF_SIGNED_CERT_IN_CHAIN` or `UNABLE_TO_GET_ISSUER_CERT_LOCALLY`. That happens
behind a TLS-inspecting proxy (corporate VPN, Zscaler, Netskope and similar).

Fix: put that proxy's root CA, PEM encoded, here with a `.crt` extension, then rebuild.

    cp ~/Downloads/corp-root-ca.pem images/certs/corp-root-ca.crt
    scripts/up.sh --build

The builds append every `*.crt` in this folder to the image's trust store and point
`NODE_EXTRA_CA_CERTS` at it. TLS verification stays on. `*.crt` and `*.pem` files
here are ignored by git.
