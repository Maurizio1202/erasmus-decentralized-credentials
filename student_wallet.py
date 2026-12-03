import json
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization
import os

class StudentWallet:
    def __init__(self, student_id):
        self.student_id = student_id
        self.wallet_dir = f"student_wallets/{student_id}"
        os.makedirs(self.wallet_dir, exist_ok=True)
        self.private_key_path = os.path.join(self.wallet_dir, "student_private_key.pem")
        self.public_key_path = os.path.join(self.wallet_dir, "student_public_key.pem")
        self.credential_path = os.path.join(self.wallet_dir, "signed_credential.json")


    def generate_or_load_keys(self):
        if os.path.exists(self.private_key_path) and os.path.exists(self.public_key_path):
            print("[Student Wallet] Chiavi già esistenti. Caricamento completato.")
            return

        print("[Student Wallet] Generazione nuove chiavi RSA per lo studente...")
        private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        public_key = private_key.public_key()

        with open(self.private_key_path, "wb") as f:
            f.write(private_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption()
            ))

        with open(self.public_key_path, "wb") as f:
            f.write(public_key.public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo
            ))



    def export_public_key(self):
        if not os.path.exists(self.public_key_path):
            raise FileNotFoundError("Chiave pubblica non trovata, genera prima le chiavi.")

        with open(self.public_key_path, "rb") as f:
            public_key_pem = f.read()
        return public_key_pem

    def save_credential(self, credential: dict):
        # usa lo stesso percorso della classe, non un'altra cartella "wallets"
        os.makedirs(self.wallet_dir, exist_ok=True)

        with open(self.credential_path, "w") as f:
            json.dump(credential, f, indent=4)
        print(f"[Student Wallet] Credenziale salvata in {self.credential_path}")


    def load_credential(self):
        if not os.path.exists(self.credential_path):
            raise FileNotFoundError(f"[Student Wallet] Nessuna credenziale trovata in {self.credential_path}")
        
        with open(self.credential_path, "r") as f:
            credential = json.load(f)
        
        print(f"[Student Wallet] Credenziale caricata da {self.credential_path}")
        return credential