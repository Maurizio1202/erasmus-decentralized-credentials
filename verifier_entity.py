import os
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography import x509
from cryptography.x509.oid import NameOID
import json
import base64
from cryptography.hazmat.primitives.asymmetric import padding
from merkle_tree import MerkleTree
from datetime import datetime, timezone

def generate_verifier_key_and_csr(verifier_dir="verifier"):
    print("\n[Verifier] Generazione chiavi ...")

    os.makedirs(verifier_dir, exist_ok=True)

    # Generazione chiave privata
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    private_key_path = os.path.join(verifier_dir, "verifier.key.pem")
    with open(private_key_path, "wb") as f:
        f.write(private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption()
        ))
    print(f"[Verifier] Chiave privata salvata in '{private_key_path}'")

    # Salvataggio chiave pubblica
    public_key = private_key.public_key()
    public_key_path = os.path.join(verifier_dir, "verifier.pub.pem")
    with open(public_key_path, "wb") as f:
        f.write(public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        ))
    print(f"[Verifier] Chiave pubblica salvata in '{public_key_path}'")

    # Generazione CSR
    csr = x509.CertificateSigningRequestBuilder().subject_name(x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, "IT"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Universita di Salerno"),
        x509.NameAttribute(NameOID.COMMON_NAME, "Verifier Universita di Salerno"),
    ])).sign(private_key, hashes.SHA256())

    csr_path = os.path.join(verifier_dir, "verifier.csr.pem")
    with open(csr_path, "wb") as f:
        f.write(csr.public_bytes(serialization.Encoding.PEM))

    print(f"[Verifier] Invio di (Certificate Signing Request) alla CA ...")

    return csr_path, public_key_path


class Verifier:
    def __init__(self, ue_public_key_pem_path):
        with open(ue_public_key_pem_path, "rb") as f:
            self.ue_public_key = serialization.load_pem_public_key(f.read())

    def verify_vc_signature(self, vc_dict, signature_b64):
        vc_bytes = json.dumps(vc_dict, sort_keys=True).encode('utf-8')
        signature = base64.b64decode(signature_b64)
        try:
            self.ue_public_key.verify(
                signature,
                vc_bytes,
                padding.PKCS1v15(),
                hashes.SHA256()
            )
            print("[Verifier] Firma VC valida.")
            return True
        except Exception as e:
            print(f"[Verifier] Verifica firma VC fallita: {e}")
            return False

    def generate_challenge(self):
        import os
        return os.urandom(32)

    def verify_student_response(self, challenge, response_signature_b64, student_pub_key_pem):
        student_pub_key = serialization.load_pem_public_key(student_pub_key_pem)
        signature = base64.b64decode(response_signature_b64)
        try:
            student_pub_key.verify(
                signature,
                challenge,
                padding.PKCS1v15(),
                hashes.SHA256()
            )
            print("[Verifier] Autenticazione studente riuscita.")
            return True
        except Exception as e:
            print(f"[Verifier] Autenticazione studente fallita: {e}")
            return False
        
        
def verify_merkle_proofs(selected_exams, proofs):
    print("\n[Verifier] Controllo. Verifica delle Merkle Proof per ogni esame selezionato ...")

    for i, exam in enumerate(selected_exams):
        proof_obj = proofs[i]
        merkle_root = proof_obj.get("merkleRoot")
        hashed_leaf = proof_obj.get("hashedLeaf")
        proof = proof_obj.get("proofValue")

        # Se il proof è una stringa (ad es. caricata male), prova a deserializzarla
        if isinstance(proof, str):
            try:
                proof = json.loads(proof)
            except Exception as e:
                print(f"[Verifier] Errore nel parsing della proof JSON: {e}")
                return False

        # Controllo struttura
        if not isinstance(proof, list) or not all(isinstance(p, dict) for p in proof):
            print(f"[Verifier] Formato Merkle proof non valido per esame {i + 1}.")
            return False

        # Verifica effettiva
        if MerkleTree.verify_proof(hashed_leaf, proof, merkle_root):
            print(f"[Verifier] Proof valida per attributo {i + 1}")
        else:
            print(f"[Verifier] Proof NON valida per attributo {i + 1}")
            return False

    return True


def check_issuance_date(vc_json):
    issuance_date_str = vc_json.get("issuanceDate")
    if not issuance_date_str:
        print("[Verifier] Attenzione: campo 'issuanceDate' mancante nella VC.")
        return False

    try:
        issuance_date = datetime.fromisoformat(issuance_date_str.replace("Z", "+00:00"))
    except Exception as e:
        print(f"[Verifier] Formato 'issuanceDate' non valido: {e}")
        return False

    now = datetime.now(timezone.utc)

    if issuance_date > now:
        print("[Verifier] Errore: 'issuanceDate' è nel futuro.")
        return False

    # Opzionale: rifiuta VC troppo vecchie (es. più di 5 anni)
    max_age_years = 5
    if issuance_date < now.replace(year=now.year - max_age_years):
        print(f"[Verifier] Errore: VC troppo vecchia (più di {max_age_years} anni).")
        return False

    print("[Verifier] Controllo 'issuanceDate' superato.")
    return True