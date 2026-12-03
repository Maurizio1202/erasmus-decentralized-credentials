import os
import json
import hashlib
import re
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography import x509
from cryptography.x509.oid import NameOID
import datetime
import base64

import did_manager
from merkle_tree import MerkleTree, sha256


def sign_credential(credential_dict, private_key_path):
    with open(private_key_path, "rb") as f:
        private_key = serialization.load_pem_private_key(f.read(), password=None)

    credential_to_sign = credential_dict.copy()
    credential_to_sign.pop("proof", None)
    serialized = json.dumps(credential_to_sign, separators=(',', ':'), sort_keys=True).encode("utf-8")

    signature = private_key.sign(
        serialized,
        padding.PKCS1v15(),
        hashes.SHA256()
    )

    signature_b64 = base64.b64encode(signature).decode("utf-8")

    credential_dict["proof"] = {
        "type": "RsaSignature2023",
        "created": datetime.datetime.utcnow().isoformat() + "Z",
        "proofPurpose": "assertionMethod",
        "verificationMethod": "did:web:universita-di-rennes#keys-1",
        "proofValue": signature_b64
    }

    return credential_dict

def generate_issuer_key_and_csr(issuer_dir="issuer"):
    os.makedirs(issuer_dir, exist_ok=True)

    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    private_key_path = os.path.join(issuer_dir, "issuer.key.pem")
    with open(private_key_path, "wb") as f:
        f.write(private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption()
        ))

    public_key = private_key.public_key()
    public_key_path = os.path.join(issuer_dir, "issuer.pub.pem")
    with open(public_key_path, "wb") as f:
        f.write(public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        ))

    csr = x509.CertificateSigningRequestBuilder().subject_name(x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, "FR"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Universita degli Studi di Rennes"),
        x509.NameAttribute(NameOID.COMMON_NAME, "Issuer Universita di Rennes"),
    ])).sign(private_key, hashes.SHA256())

    csr_path = os.path.join(issuer_dir, "issuer.csr.pem")
    with open(csr_path, "wb") as f:
        f.write(csr.public_bytes(serialization.Encoding.PEM))

    return csr_path


def get_student_academic_data(student_id):
    academic_records = {
        "STUDENT104": {
            "name": "Alessandro Bastoni",
            "email": "student104@example.org",
            "homeUniversity": {
                "name": "Universita degli Studi di Salerno",
                "country": "Italia",
                "ErasmusCode": "I SALERNO132"
            },
            "hostUniversity": {
                "name": "Universita di Rennes",
                "country": "Francia",
                "ErasmusCode": "F RENNES1497"
            },
            "mobilityPeriod": {
                "startDate": "2025-09-22",
                "endDate": "2026-02-28"
            },
            "mobilityType": "Échange d'étudiants (Niveau Master)",
            "exams": [
                {"name": "Algoritmi e strutture dati", "grade": 28, "date": "2023-02-15"},
                {"name": "Sistemi Operativi", "grade": 30, "date": "2023-06-10"},
                {"name": "Ingegneria del Software", "grade": 27, "date": "2023-07-01"}
            ],
            "optionalExperience": {
                "canteen": True,
                "dormitory": True,
                "extracurricularActivities": ["Hackathon Erasmus", "Atelier de théâtre"],
                "optionalCourses": []
            }
        }
    }

    return academic_records.get(student_id, {
        "name": "Sconosciuto",
        "email": "N/D",
        "homeUniversity": {},
        "hostUniversity": {},
        "mobilityPeriod": {},
        "mobilityType": "",
        "exams": [],
        "optionalExperience": {}
    })


def revoke_credential(credential, did_manager, identity_sc, issuer_did_document, revocation_list_path):
    proofs = credential.get("proof", [])

    if isinstance(proofs, dict):
        proofs = [proofs]

    rsa_proof = None
    for p in proofs:
        if p.get("type") == "RsaSignature2023":
            rsa_proof = p
            break

    if rsa_proof is None:
        raise Exception("Nessuna proof di tipo RsaSignature2018 trovata nella credenziale")

    signature_value = rsa_proof.get("proofValue")
    if not signature_value:
        raise Exception("proofValue non trovato nella proof")

    leaf_hash = sha256(signature_value)

    try:
        with open(revocation_list_path, "r") as f:
            revocation_list = json.load(f)
    except FileNotFoundError:
        revocation_list = []

    if leaf_hash not in revocation_list:
        revocation_list.append(leaf_hash)

    merkle_tree = MerkleTree(revocation_list)

    with open(revocation_list_path, "w") as f:
        json.dump(revocation_list, f, indent=4)

    identity_sc.update_did_document(issuer_did_document)

    merkle_proof = merkle_tree.get_proof_for_leaf(leaf_hash)
    return merkle_proof