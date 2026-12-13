# engine-only

ModSecurity with the image's published configuration and **no CRS**. The image's
`modsecurity.conf` follows ModSecurity's `modsecurity.conf-recommended`: JSON/XML body
processors, body and argument limits, and the body-error rules 200002-200007.

Use it as the floor: anything blocked here is the engine's doing, not CRS's. Paranoia
level does not apply, so `matrix.sh` runs it once.

`before-crs.conf` and `after-crs.conf` are empty and not loaded (the template below
does not include the CRS rules folder). `setup.conf.template` replaces the image's
template of the same name.
