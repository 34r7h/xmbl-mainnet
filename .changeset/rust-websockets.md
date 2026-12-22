---
"@xmbl/core": patch
---

The Rust node (`xmbl-node`) listens on `/ws` listen addresses and dials `/ws`, `/wss` and `/tls/ws` multiaddrs by IP or DNS name, including the JS `/http-path/<path>` form of a broker's `mesh_join`, so a NAT'd Rust node joins the mesh through the broker's 443 proxy. `XMBL_TLS_CA_FILE` adds trusted certificates to the webpki roots.
