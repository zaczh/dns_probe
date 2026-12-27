# Changelog

## v0.1.12 (12/27/2026)

### Added

- Reload the IP databases every 6 hours, so that updated files take effect without a restart.
- TCP keepalive to detect dead connections.
- Close connections which do not finish the TLS handshake within 10 seconds.

## v0.1.11 (12/27/2026)

### Added

- Copy buttons for IP addresses.

### Changed

- Show the location and ISP of IP addresses from the ip2region database. `dns_probe_frontend` now requires `--ip-db-dir`, a directory containing `ipv4_source.txt` and `ipv6_source.txt`.
- Load the IP databases at startup, so that a bad ASN file fails the startup instead of the first request.
- Drop HTTP/1.0 support.

### Fixed

- Deadlock when IPv4 and IPv6 probe requests are handled at the same time.
- Invalid JSON responses when an ISP name contains quotes or backslashes.
- Exit on SIGTERM and Ctrl+C.

## v0.1.8 (7/13/2025)

### Fixed

- Update website's description meta.
- Update lang.

## v0.1.6 (6/22/2025)

### Fixed

- Bump versions.

## v0.1.5 (6/1/2025)

### Fixed

- URL path handling.

## v0.1.4 (1/6/2025)

### Fixed

- Change font size.
- Bump versions.

## v0.1.3 (9/3/2024)

### Fixed

- Reuse probe HTTP requests to show IP addresses.
- Bump versions.

## v0.1.2 (8/19/2024)

### Fixed

- Crash of the http3 server.

## v0.1.1 (8/19/2024)

### Changed

- Correct the error in the scheme picture.

## v0.1.0 (8/15/2024)
*Initial release*

