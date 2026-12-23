# meshvpn-lab

MeshVPN test lab: end-to-end harnesses, network-namespace censorship emulation, meters and engine spikes.

This repository is a component of [MeshVPN](https://github.com/Petrenko-Daniil/meshvpn) and is
checked out there as the `lab/` submodule. It is built and tested from the umbrella
repository (Go workspace, shared Makefile and CI):

```sh
git clone --recursive https://github.com/Petrenko-Daniil/meshvpn.git
cd meshvpn && make check
```

Rules for contributors and coding agents, the decision process and the commit format are
defined in the umbrella repository: [AGENTS.md](https://github.com/Petrenko-Daniil/meshvpn/blob/main/AGENTS.md),
[CONTRIBUTING.md](https://github.com/Petrenko-Daniil/meshvpn/blob/main/CONTRIBUTING.md).
Issues and decisions are tracked in the umbrella repository.

The field-test program for testers is described in [fieldagent/README.md](fieldagent/README.md).

Status: pre-alpha, under active development.
