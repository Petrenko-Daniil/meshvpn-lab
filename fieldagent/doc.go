// Package fieldagent is the field-test program for consenting testers
// (issue #29): signed network checks and signed self-updates.
//
// Nothing a server sends is acted on unless it carries an ed25519 signature of
// the offline release key pinned into the binary. Checks are typed network
// probes with hard limits; the only program the agent ever starts on behalf of
// a manifest is its own verified replacement. See README.md.
package fieldagent
