import hashlib
import json
from datetime import datetime

class Block:
    def __init__(self, index, timestamp, data_type, did, data_hash, previous_hash):
        self.index = index
        self.timestamp = timestamp
        self.data_type = data_type
        self.did = did
        self.data_hash = data_hash
        self.previous_hash = previous_hash
        self.hash = self.compute_hash()

    def compute_hash(self):
        block_content = {
            "index": self.index,
            "timestamp": self.timestamp,
            "data_type": self.data_type,
            "did": self.did,
            "data_hash": self.data_hash,
            "previous_hash": self.previous_hash
        }
        block_string = json.dumps(block_content, sort_keys=True).encode()
        return hashlib.sha256(block_string).hexdigest()


class Blockchain:
    def __init__(self):
        self.chain = []
        self.create_genesis_block()

    def create_genesis_block(self):
        genesis_block = Block(
            index=0,
            timestamp=str(datetime.utcnow()),
            data_type="genesis",
            did="N/A",
            data_hash="0" * 64,
            previous_hash="0" * 64
        )
        self.chain.append(genesis_block)

    def add_block(self, data_type, did, data_hash):
        previous_block = self.chain[-1]
        new_block = Block(
            index=len(self.chain),
            timestamp=str(datetime.utcnow()),
            data_type=data_type,
            did=did,
            data_hash=data_hash,
            previous_hash=previous_block.hash,
            
        )
        self.chain.append(new_block)
        #print(f"[Blockchain]  Aggiunto blocco {data_type.upper()} per DID: {did}")


    def is_hash_registered(self, data_type, did, expected_hash):
        for block in self.chain:
            if block.data_type == data_type and block.did == did:
                return block.data_hash == expected_hash
        return False

    def print_chain(self):
        for block in self.chain:
            print(vars(block))


def export_blockchain_to_json(blockchain_instance, filename="blockchain.json"):
    chain_data = []
    for block in blockchain_instance.chain:
        chain_data.append(vars(block))
    with open(filename, "w") as f:
        json.dump(chain_data, f, indent=4)