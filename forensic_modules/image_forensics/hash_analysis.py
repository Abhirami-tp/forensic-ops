"""
Hash Analysis Module for Image Forensics
Generates cryptographic hashes for evidence integrity
"""
import hashlib
from typing import Dict

class HashAnalyzer:
    """Generate cryptographic hashes for digital evidence"""
    
    def __init__(self, file_path: str):
        self.file_path = file_path
        
    def calculate_hashes(self) -> Dict[str, str]:
        """
        Calculate MD5, SHA-1, and SHA-256 hashes
        Returns: Dictionary with hash algorithm names and values
        """
        hashes = {}
        
        # Read file in binary mode
        with open(self.file_path, 'rb') as f:
            file_data = f.read()
            
        # Calculate MD5
        hashes['md5'] = hashlib.md5(file_data).hexdigest()
        
        # Calculate SHA-1
        hashes['sha1'] = hashlib.sha1(file_data).hexdigest()
        
        # Calculate SHA-256
        hashes['sha256'] = hashlib.sha256(file_data).hexdigest()
        
        return hashes
    
    def verify_hash(self, hash_value: str, algorithm: str = 'sha256') -> bool:
        """
        Verify if provided hash matches calculated hash
        """
        calculated_hashes = self.calculate_hashes()
        return calculated_hashes.get(algorithm.lower()) == hash_value.lower()
