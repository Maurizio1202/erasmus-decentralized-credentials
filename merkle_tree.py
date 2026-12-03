import hashlib
import re

def sha256(data):
    """Calcola l'hash SHA256 di una stringa."""
    return hashlib.sha256(data.encode('utf-8')).hexdigest()

def is_sha256_hash(s):
    """Verifica se una stringa è un hash SHA256 valido (64 caratteri esadecimali)."""
    return len(s) == 64 and bool(re.fullmatch(r'[0-9a-fA-F]+', s))

class MerkleTree:
    def __init__(self, leaves):
        processed_leaves = []
        for leaf in leaves:
            if isinstance(leaf, str) and is_sha256_hash(leaf):
                processed_leaves.append(leaf)
            else:
                processed_leaves.append(sha256(leaf))
        self.leaves = processed_leaves
        self.tree = self.build_tree(self.leaves)

    def build_tree(self, leaves):
        tree = [leaves]
        while len(tree[-1]) > 1:
            layer = []
            current_layer = tree[-1]
            for i in range(0, len(current_layer), 2):
                left = current_layer[i]
                right = current_layer[i + 1] if i + 1 < len(current_layer) else left
                combined = sha256(left + right)
                layer.append(combined)
            tree.append(layer)
        return tree

    def get_root(self):
        if not self.tree or not self.tree[-1]:
            return "0" * 64
        return self.tree[-1][0]



    def get_proof_for_leaf(self, hashed_leaf: str):
        try:
            index = self.leaves.index(hashed_leaf)
        except ValueError:
            raise ValueError("Foglia non trovata nell'albero")

        proof = []
        current_index = index

        for layer in self.tree[:-1]:
            # Se la foglia corrente è l'ultima in un livello dispari, è stata duplicata.
            # Il suo "fratello" per la proof è sé stessa.
            if len(layer) % 2 != 0 and current_index == len(layer) - 1:
                sibling_hash = layer[current_index] # La foglia è accoppiata con sé stessa
                position = "left" 
                proof.append({"position": position, "hash": sibling_hash})
            else:
               
                pair_index = current_index ^ 1 

                if pair_index < len(layer): 
                    sibling_hash = layer[pair_index]
                    position = "left" if pair_index < current_index else "right"
                    proof.append({"position": position, "hash": sibling_hash})
 

            current_index //= 2

        return proof

    def get_proof(self, index):
        proof = []
        for layer in self.tree[:-1]:
            pair_index = index ^ 1
            if pair_index < len(layer):
                position = "left" if pair_index < index else "right"
                proof.append({
                    "position": position,
                    "hash": layer[pair_index]
                })
            index = index // 2
        return proof

    @staticmethod
    def verify_proof(hashed_leaf, proof, root):
        computed_hash = hashed_leaf
        for p in proof:
            if p["position"] == "left":
                computed_hash = hashlib.sha256((p["hash"] + computed_hash).encode()).hexdigest()
            else:
                computed_hash = hashlib.sha256((computed_hash + p["hash"]).encode()).hexdigest()
        return computed_hash == root