// Package lab is the root of the MeshVPN lab module: a censorship emulation
// stand built on network namespaces and nftables (censor/), end-to-end tests
// (e2e/) and the third-party client compatibility matrix (compat/).
//
// Censorship scenarios are data, not code: freeze after N packets or bytes
// (TCP and UDP), SNI block, IP/CIDR block, UDP blackhole, throttling, allowlists.
package lab
