// Package meter implements the MeshVpn interruption meter, measuring how long
// connectivity through a VPN client is disrupted while switching paths under
// censorship (blocking or flow freezing).
//
// It provides both a target server ([Serve], [NewHandler]) and a concurrent
// probe runner ([Run]) that drives three traffic shapes:
//   - "short": periodic HTTP GET /generate_204 probes, each on a fresh TCP
//     connection (keep-alives disabled).
//   - "long": continuous HTTP GET /hold streams that detect read stalls and
//     stream-break reconnect latencies.
//   - "udp": periodic UDP echo probes carrying sequence numbers.
//
// # Definitions
//
// A "success" is:
//   - for short: a completed HTTP GET /generate_204 returning status 204;
//   - for udp: a received UDP echo reply matching an outstanding sequence number;
//   - for long: a Read call returning n > 0 bytes from the /hold stream.
//
// An "interruption" (gap) for a stream type is the elapsed time between two
// consecutive successes (last success to next success) when that duration
// exceeds the stream's threshold:
//   - short and udp: max(3*interval, 600ms);
//   - long: the configured stall threshold (default 500ms).
//
// Each gap records start_ms and end_ms as monotonic offsets from the start of
// the run, along with dur_ms. For long streams, reconnect latencies after
// stream breaks are also recorded.
package meter
