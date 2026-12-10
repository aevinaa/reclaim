# 

# \# RECLAIM

# 

# \*\*Distributed trust recovery when centralized identity systems can no longer be trusted.\*\*

# 

# RECLAIM is a distributed recovery system that enables organizations to securely recover from compromised Identity and Access Management (IAM) systems.

# 

# Rather than allowing a potentially compromised authority to approve its own recovery, RECLAIM uses five independent peers to collectively authorize recovery through a \*\*3-of-5 quorum\*\*.

# 

# \## How It Works

# 

# 1\. \*\*Detect:\*\* Identify an IAM trust failure.

# 2\. \*\*Verify:\*\* Validate peer identities and known-good trust evidence.

# 3\. \*\*Authorize:\*\* Collect at least three valid peer signatures.

# 4\. \*\*Recover:\*\* Activate a time-limited Recovery Epoch with scoped credentials.

# 5\. \*\*Audit:\*\* Record recovery actions in a signed, hash-linked audit history.

# 

# \## Features

# 

# \- Distributed 3-of-5 recovery authorization

# \- Ed25519 digital signatures

# \- Peer identity verification and quarantine

# \- Trust Capsules for workload integrity evidence

# \- Time-limited Recovery Epochs

# \- Scoped recovery credentials

# \- Live monitoring and recovery simulations

# \- Verifiable audit history

# 

# \## Architecture

# 

# | Component | Technology |

# |---|---|

# | Backend | Go |

# | Frontend | React, TypeScript, Vite |

# | Peer networking | libp2p |

# | Secure transport | Noise |

# | Message distribution | GossipSub |

# | Cryptography | Ed25519 |

# | Policy engine | Open Policy Agent |

# | Monitoring | Prometheus |

# 

# \## Project Structure

# 

# ```text

# RECLAIM/

# ├── backend/       # Distributed recovery engine

# ├── frontend/      # Operator console

# ├── scripts/       # Startup and utility scripts

# ├── tests/         # Integration tests

# └── README.md

# ```

# 

# \## Getting Started

# 

# \### Requirements

# 

# \- Go 1.26.6

# \- Node.js 20.19+ or 22.12+

# \- npm

# 

# \### Start the Backend (Windows)

# 

# ```powershell

# cd backend

# powershell -ExecutionPolicy Bypass -File scripts\\start-local.ps1 -WithoutAnalyst

# ```

# 

# \### Start the Frontend

# 

# Open another terminal:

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

# \## Project Status

# 

# RECLAIM is a working prototype demonstrating distributed trust recovery, peer authorization, scoped recovery credentials and audit verification.

# 

# It is not production-ready. Further work is required in areas such as persistent state, operator authentication, key management and deployment hardening.

# 

# \---

# 

# \*\*When trust breaks, reclaim it collectively.\*\*



