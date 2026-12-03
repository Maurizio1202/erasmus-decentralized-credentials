# Decentralized and Secure Management of Erasmus Academic Credentials

Simulated implementation of a decentralized system to **issue, selectively disclose, verify and revoke academic credentials** for student mobility programs such as Erasmus. The goal is to improve security, interoperability and privacy compared with today's centralized, paper- or email-based exchange of transcripts between universities.

Developed for the *Algorithms and Protocols for Security* course (MSc in Computer Engineering, University of Salerno, 2025).

---

## How it works

The simulation models the full lifecycle of a Verifiable Credential (VC) between a home university (issuer), a host university (verifier) and a student:

1. **Accreditation Authority (CA)** – creates a root certificate and signs the CSRs of issuers and verifiers, but only if they appear in a list of authorized entities (`authorized_entities.json`).
2. **Decentralized identifiers (DIDs)** – every actor gets a DID and a DID Document with its public key; DID Documents and certificates are anchored on a simulated blockchain through smart contracts.
3. **Credential issuance** – after **password + OTP** authentication (with exponential back-off on OTP requests), the issuer builds the student's credential, hashes each exam into a **Merkle tree** and signs the credential with RSA.
4. **Student wallet** – the student stores the credential encrypted (AES) in a local wallet together with an RSA key pair.
5. **Selective disclosure** – the student reveals only the exams the verifier needs, together with their **Merkle proofs**; all other grades stay private.
6. **Verification** – the verifier checks the issuer's signature, the Merkle proofs against the signed root, the issuance date, the on-chain hashes and a **challenge–response** that proves the student owns the credential.
7. **Revocation** – the issuer adds the credential's hash to a revocation list, rebuilds the list's Merkle tree and updates its DID Document on-chain, so verifiers can check revocation status.

## Repository structure

```text
├── main.py                    # End-to-end simulation of the whole protocol
├── accreditation_entity_ca.py # Root CA: certificate creation and CSR signing
├── authorized_entities.json   # Entities the CA is allowed to accredit
├── did_manager.py             # DID generation, DID Documents, resolution
├── blockchain.py              # Minimal blockchain used as a public registry
├── smart_contracts.py         # Identity and credential smart contracts
├── issuer_entity.py           # Issuer: keys/CSR, credential signing, revocation
├── student.py                 # Student authentication (password + OTP)
├── student_wallet.py          # Encrypted credential wallet
├── verifier_entity.py         # Verifier: signature, Merkle proof and challenge checks
└── merkle_tree.py             # Merkle tree for selective disclosure
```

## Running the simulation

Requires **Python 3.10+** and the `cryptography` package.

```bash
pip install cryptography
python main.py
```

The program generates keys, certificates, DID Documents, wallets and a `blockchain.json` file in the working directory (`ca/`, `issuer/`, `verifier/`, `dids/`, `student_wallets/`), and walks through issuance, selective disclosure, verification and revocation interactively in the terminal.

> All data is fictional. The demo student is `STUDENT104` with password `prova2025`; the OTP is printed in the terminal to simulate the email that a real system would send. Console messages and code comments are in Italian.

## Team

- Maurizio Iandolo
- Candido Simone Savino
