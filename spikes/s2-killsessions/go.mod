module meshvpn.local/lab/spikes/s2killsessions

go 1.26.0

require meshvpn.local/core v0.0.0

// Local workspace modules; this spike is not part of go.work.
replace (
	meshvpn.local/core => ../../../core
	meshvpn.local/spec => ../../../spec
)
