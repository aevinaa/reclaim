# \# RECLAIM

#

# \### Distributed Trust Recovery for Compromised Identity Systems

#

# RECLAIM is a distributed recovery system designed for situations where an organization's central Identity and Access Management (IAM) system can no longer be trusted.

#

# Instead of relying on the compromised authority to approve its own recovery, RECLAIM uses five independent peers to collectively authorize a controlled recovery process.

#

# \*\*At least 3 of 5 peers must approve a recovery request before a Recovery Epoch can become active.\*\*

#

# \## How It Works

#

# 1\. \*\*Detect\*\* — An IAM compromise or trust failure is identified.

# 2\. \*\*Verify\*\* — Independent peers evaluate the recovery request and known-good trust evidence.

# 3\. \*\*Authorize\*\* — A minimum of three valid peer signatures establishes quorum.

# 4\. \*\*Recover\*\* — A time-limited Recovery Epoch enables narrowly scoped recovery credentials.

# 5\. \*\*Audit\*\* — Signed, hash-linked events provide a verifiable record of recovery activity.

#

# RECLAIM does not replace IAM during normal operation. It provides an alternative authorization path for controlled recovery when the primary identity authority is untrusted.

#

# \## Key Features

#

# \- Five-peer distributed authorization with a 3-of-5 quorum.

# \- Ed25519-based peer identity and signature verification.

# \- Trust Capsules for known-good workload evidence.

# \- Time-limited Recovery Epochs and scoped credentials.

# \- Peer monitoring, quarantine and recovery simulations.

# \- Hash-linked, signed audit history.

# \- Live operator console connected to the backend.

#

# \## Technology Stack

#

# | Component | Technologies |

# |---|---|

# | Backend | Go |

# | Frontend | React, TypeScript, Vite |

# | Peer networking | libp2p, Noise, GossipSub |

# | Cryptography | Ed25519 |

# | Policy engine | Open Policy Agent (OPA) |

# | Monitoring | Prometheus |

#

# \## Project Structure

#

# ```text

# RECLAIM/

# ├── backend/       # PhoenixMesh recovery engine

# ├── frontend/      # RECLAIM operator console

# ├── scripts/       # Backend startup scripts

# ├── tests/         # Integration tests

# ├── .gitignore

# └── README.md

# ```

#

# \## Getting Started

#

# \### Prerequisites

#

# \- Go 1.26.6 or later

# \- Node.js 20.19+ or 22.12+

# \- npm

#

# Docker Compose is optional.

#

# \### 1. Start the Backend (Windows)

#

# ```powershell

# cd backend

# powershell -ExecutionPolicy Bypass -File scripts\\start-local.ps1 -WithoutAnalyst

# ```

#

# The coordinator runs at `http://127.0.0.1:8200`.

#

# \### 2. Start the Frontend

#

# Open a second terminal:

#

# ```powershell

# cd frontend

# copy .env.example .env

# npm install

# npm run dev

# ```

#

# Open `http://127.0.0.1:5173` in your browser.

#

# \### 3. Build the Frontend

#

# ```powershell

# npm run build

# ```

#

# \## Prototype Status

#

# RECLAIM is a working security-focused prototype. It demonstrates distributed recovery authorization, peer verification, scoped recovery credentials and audit verification.

#

# It is not a production-ready identity system. Production deployment would require additional hardening, secure key management, durable state, authenticated operator access and independently validated workload attestation.

#

# \---

#

# \*\*RECLAIM — When trust breaks, reclaim it collectively.\*\*

