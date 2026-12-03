from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.asymmetric import rsa
import os, shutil, json, datetime
from datetime import datetime, timedelta, timezone


# Crea l'Ente di Accreditamento (CA)
def initialize_ca():

    print("\n\n[EA] Inizializzazione Ente di Accreditamento ...")

    ca_dir = "ca"

    # --- Elimina la directory 'ca' se esiste ---
    if os.path.exists(ca_dir):
        shutil.rmtree(ca_dir)

    # --- 1. Prepara la struttura delle directory ---
    certs_dir = os.path.join(ca_dir, "certs")
    crl_dir = os.path.join(ca_dir, "crl")
    newcerts_dir = os.path.join(ca_dir, "newcerts")
    private_dir = os.path.join(ca_dir, "private")

    directories_to_create = [ca_dir, certs_dir, crl_dir, newcerts_dir, private_dir]

    for directory in directories_to_create:
        os.makedirs(directory, exist_ok=True)
      

    # --- 2. Crea i file index.txt e serial (sovrascrivendoli se esistono) ---
    index_file = os.path.join(ca_dir, "index.txt")
    serial_file = os.path.join(ca_dir, "serial")

    with open(index_file, "w") as f:
        pass

   
    with open(serial_file, "w") as f:
        f.write("1000\n")


    # --- 3. Genera la chiave privata radice della CA (sovrascrivendola se esiste) ---
    root_key_path = os.path.join(private_dir, "ca.key.pem")

    print("[EA] Generazione chiavi ...")
    root_key = rsa.generate_private_key(public_exponent=65537, key_size=4096)
    with open(root_key_path, "wb") as f:
        f.write(root_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption()
        ))
    os.chmod(root_key_path, 0o400)
    print(f"[EA] Chiave privata radice della CA salvata in '{root_key_path}'")

     # --- Salva la chiave pubblica separatamente ---
    public_key = root_key.public_key()
    root_pubkey_path = os.path.join(certs_dir, "ca.pub.pem")
    with open(root_pubkey_path, "wb") as f:
        f.write(public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        ))
    print(f"[EA] Chiave pubblica della CA salvata in '{root_pubkey_path}'")


    # --- 4. Crea il certificato radice della CA (autofirmato, sovrascrivendolo se esiste) ---
    root_cert_path = os.path.join(certs_dir, "ca.cert.pem")

    print("[EA] Creazione certificato radice della CA ...")
    try:
        with open(root_key_path, "rb") as f:
            loaded_root_key = serialization.load_pem_private_key(
                f.read(),
                password=None
            )
    except ValueError as e:
        print(f"[EA] ERRORE: Impossibile caricare la chiave privata '{root_key_path}'. Dettaglio: {e}")
        return None # Restituisce None in caso di errore

    subject = issuer = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, "IT"),
        x509.NameAttribute(NameOID.STATE_OR_PROVINCE_NAME, "Europe"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Accreditation Authority for Academic Credentials"),
        x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, "Root CA Operations"),
        x509.NameAttribute(NameOID.COMMON_NAME, "Academic Credential Root CA"),
    ])

    root_cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(loaded_root_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.now(tz=timezone.utc))
        .not_valid_after(datetime.now(tz=timezone.utc) + timedelta(days=7300))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(loaded_root_key, hashes.SHA256())
    )

    root_cert_pem = root_cert.public_bytes(serialization.Encoding.PEM)

    with open(root_cert_path, "wb") as f:
        f.write(root_cert_pem)

    return root_cert_pem # Restituisce il certificato PEM della CA


#  Verifica se il soggetto nel CSR è presente tra le entità autorizzate
#  nel file authorized_entities.json.
def is_authorized_entity(csr, expected_type="Issuer", json_path="authorized_entities.json"):

    subject = csr.subject

    try:
        cn = subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value
        o = subject.get_attributes_for_oid(NameOID.ORGANIZATION_NAME)[0].value
        c = subject.get_attributes_for_oid(NameOID.COUNTRY_NAME)[0].value

    except IndexError:
        print("[EA]Errore: Il CSR non contiene tutti i campi richiesti (CN, O, C).")
        return False

    try:
        with open(json_path, "r") as f:
            data = json.load(f)
    except FileNotFoundError:
        print(f"[EA] Errore: File '{json_path}' non trovato.")
        return False

    for entity in data.get("authorized_entities", []):
        if (
            entity.get("CN") == cn and
            entity.get("O") == o and
            entity.get("C") == c and
            entity.get("type") == expected_type
        ):
            return True

    print("[EA] Entità non autorizzata: la richiesta CSR non corrisponde a nessuna entità registrata.")
    return False


def sign_csr_with_ca(csr_path, entity_type="issuer"):
    with open("ca/private/ca.key.pem", "rb") as f:
        ca_private_key = serialization.load_pem_private_key(f.read(), password=None)

    with open("ca/certs/ca.cert.pem", "rb") as f:
        ca_cert = x509.load_pem_x509_certificate(f.read())

    with open(csr_path, "rb") as f:
        csr = x509.load_pem_x509_csr(f.read())

    subject = csr.subject
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(ca_cert.subject)
        .public_key(csr.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.utcnow())
        .not_valid_after(datetime.utcnow() + timedelta(days=365))
        .sign(ca_private_key, hashes.SHA256())
    )

    cert_dir = entity_type
    os.makedirs(cert_dir, exist_ok=True)
    cert_path = os.path.join(cert_dir, f"{entity_type}.cert.pem")
    with open(cert_path, "wb") as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))

    print(f"[CA] Certificato firmato per {entity_type} e salvato in '{cert_path}'")
    return cert_path