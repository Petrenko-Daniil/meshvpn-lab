module meshvpn.local/lab

go 1.26.0

require (
	meshvpn.local/client v0.0.0
	meshvpn.local/core v0.0.0
	meshvpn.local/engine v0.0.0
	meshvpn.local/server v0.0.0
)

// Local workspace modules; replaced by real module paths when repositories are split (ADR-0013).
replace (
	meshvpn.local/client => ../client
	meshvpn.local/core => ../core
	meshvpn.local/engine => ../engine
	meshvpn.local/server => ../server
	meshvpn.local/spec => ../spec
)
