# Elektron Net Improvement Proposals (EIPs)

This repository contains the official Elektron Net Improvement Proposals.

EIPs are design documents that provide information to the Elektron Net community or describe new features for the Elektron Net protocol, clients, or related processes. EIPs are the primary mechanism for proposing new features, collecting community input, and documenting design decisions.

## Project links

- Main repository: [`elektron-net`](https://github.com/kutlusoy/elektron-net) (reference implementation and ground truth for all protocol facts)
- Website: https://elektron-net.org
- Discussion: [Elektron Net Google Group](https://groups.google.com/g/elektronnet)
- X: @elektronnet and @kutlusoy
- Telegram: @elektronnet

## Process

See [EIP-1](eip-0001.md) for the full process.

### Quick start for authors
1. Discuss the idea publicly (the [Elektron Net Google Group](https://groups.google.com/g/elektronnet), GitHub Discussions, or X) before writing a formal draft.
2. Copy `eip-template.md` and fill it out.
3. Open a Pull Request.
4. An EIP Editor assigns a number and merges when the formal criteria are met.

Having an EIP published here does **not** mean it has consensus or will be adopted. Adoption is decided by implementations, nodes, and the community.

## EIP Editors
- Ali Kutlusoy (@kutlusoy)

## Status Overview
| Number | Title | Author | Type | Status |
|--------|-------|--------|------|--------|
| 1 | EIP Process | Ali Kutlusoy | Process | Deployed |
| 2 | Post-Quantum Signature Scheme for Elektron Net (DOA-PQ) | Ali Kutlusoy | Specification | Draft |

Reference implementation of EIP-2 so far: the pre-activation payment guard and the `ispq` address detection on the `DOAPQ` branch of [`elektron-net`](https://github.com/kutlusoy/elektron-net). No PQ consensus rule is implemented yet. Details are in [`docs/eip-0002-impact-report.md`](docs/eip-0002-impact-report.md), Section 7.1.
