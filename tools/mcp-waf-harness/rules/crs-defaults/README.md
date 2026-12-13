# crs-defaults

The CRS image's **published defaults**, unchanged: ModSecurity's recommended engine
configuration plus OWASP CRS with `crs-setup.conf` at its defaults (paranoia level 1,
inbound threshold 5, outbound threshold 4, CRS default allowed methods and content
types). No exclusions, no custom rules, no `waf.env`.

This is the baseline. Run it at each paranoia level (`--paranoia 1..4`) to see what CRS
itself does and does not do for MCP traffic; every other rule set is compared with it.
