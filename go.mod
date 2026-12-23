module meshvpn.local/lab

go 1.27.5

require (
	github.com/sagernet/quic-go v0.61.0-sing-box-mod.16
	github.com/sagernet/sing v0.9.7-0.20261206004712-46da6330808e
	golang.org/x/sys v0.51.0
	meshvpn.local/client v0.0.0
	meshvpn.local/core v0.0.0
	meshvpn.local/engine v0.0.0
	meshvpn.local/server v0.0.0
	meshvpn.local/spec v0.0.0
)

// Local workspace modules; replaced by real module paths when repositories are split (ADR-0013).
replace (
	meshvpn.local/client => ../client
	meshvpn.local/core => ../core
	meshvpn.local/engine => ../engine
	meshvpn.local/server => ../server
	meshvpn.local/spec => ../spec
)

// Engine base: sing-box-lx (ADR-0023, ADR-0029), fetched into
// engine/third_party/sing-box-lx by engine/third_party/fetch.sh.
replace (
	github.com/metacubex/utls => ../engine/third_party/sing-box-lx/submodules/utls
	github.com/sagernet/gvisor => ../engine/third_party/sing-box-lx/submodules/gvisor
	github.com/sagernet/sing-box => ../engine/third_party/sing-box-lx
	github.com/sagernet/sing-quic => ../engine/third_party/sing-quic
	github.com/sagernet/sing-tun => ../engine/third_party/sing-box-lx/submodules/sing-tun
	github.com/sagernet/sing-vmess => ../engine/third_party/sing-vmess
	github.com/sagernet/wireguard-go => ../engine/third_party/sing-box-lx/submodules/wireguard-go
)
