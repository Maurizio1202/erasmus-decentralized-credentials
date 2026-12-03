import os
import json
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

#    Gestisce la creazione, salvataggio e risoluzione di DID (Decentralized Identifiers)
#    e dei relativi DID Documents per un ambiente simulato, basato su un approccio tipo did:web.
#    I DID Document vengono salvati e risolti da file locali.

class DIDManager:
    
    def __init__(self, did_storage_path="dids"):

        self.did_storage_path = did_storage_path
        os.makedirs(self.did_storage_path, exist_ok=True)
    

    def generate_did(self, entity_name: str) -> str:
        # Semplice formattazione del nome per l'uso nel DID (es. minuscolo, trattini al posto degli spazi)
        formatted_name = entity_name.lower().replace(" ", "-").replace("à", "a").replace("è", "e").replace("ì", "i").replace("ò", "o").replace("ù", "u")
        did = f"did:web:{formatted_name}"
        return did


    def create_did_document(self, did: str, public_key_pem: bytes, entity_type: str = "Person", revocation_root: str = None) -> dict:
        key_id = f"{did}#key-1"

        did_document = {
            "@context": [
                "https://www.w3.org/ns/did/v1",
                {"@vocab": "https://www.w3.org/ns/did#"}
            ],
            "id": did,
            "verificationMethod": [
                {
                    "id": key_id,
                    "type": "RsaVerificationKey2018",
                    "controller": did,
                    "publicKeyPem": public_key_pem.decode('utf-8')
                }
            ],
            "authentication": [key_id],
            "assertionMethod": [key_id],
            "service": [
                {
                    "id": f"{did}#service-1",
                    "type": f"{entity_type}Service",
                    "serviceEndpoint": f"https://example.com/{formatted_did_path(did)}/did.json"
                }
            ]
        }

       
        if entity_type == "Issuer" and revocation_root is not None:
            did_document["revocation"] = {
                "type": "MerkleRevocation2024",
                "revocationListMerkleRoot": revocation_root
            }

        return did_document


    def save_did_document(self, did_document: dict):

        did_id = did_document["id"]
        file_name = f"{did_id.split(':')[-1]}.json"
        file_path = os.path.join(self.did_storage_path, file_name)

        with open(file_path, "w") as f:
            json.dump(did_document, f, indent=2)
        print(f"\nDID Document per '{did_id}' salvato in '{file_path}'.")


    def resolve_did(self, did: str) -> dict:
      
        file_name = f"{did.split(':')[-1]}.json"
        file_path = os.path.join(self.did_storage_path, file_name)

        if not os.path.exists(file_path):
            raise FileNotFoundError(f"\nDID Document per '{did}' non trovato in '{file_path}'.")

        with open(file_path, "r") as f:
            did_document = json.load(f)
        print(f"\nDID Document per '{did}' caricato da '{file_path}'.")
        return did_document


# Funzione helper per formattare il path nel service endpoint (opzionale)
def formatted_did_path(did: str) -> str:
    return did.replace('did:', '').replace(':', '/')