# core/modern.py
"""Modern cipher implementations (DES and AES) with multiple modes of operation.

This module provides wrapper classes for DES and AES encryption/decryption
with support for various modes: ECB, CBC (DES), and ECB, OFB (AES).
"""

import os
from core.manual_des import generate_keys, des_block_process
from core.manual_aes import aes_key_expansion, aes_encrypt_block, aes_decrypt_block


# ============================================================================
# PADDING FUNCTIONS
# ============================================================================

def pad_pkcs7(data: bytes, block_size: int) -> bytes:
    """Apply PKCS#7 padding to data.
    
    Args:
        data (bytes): Data to pad.
        block_size (int): Block size (8 for DES, 16 for AES).
        
    Returns:
        bytes: Padded data.
    """
    pad_len = block_size - (len(data) % block_size)
    return data + bytes([pad_len] * pad_len)


def unpad_pkcs7(data: bytes) -> bytes:
    """Remove PKCS#7 padding from data.
    
    Args:
        data (bytes): Padded data.
        
    Returns:
        bytes: Unpadded data.
    """
    if not data:
        return data
    pad_len = data[-1]
    return data[:-pad_len]


def xor_bytes(a: bytes, b: bytes) -> bytes:
    """XOR two byte sequences of equal length.
    
    Args:
        a (bytes): First byte sequence.
        b (bytes): Second byte sequence.
        
    Returns:
        bytes: Result of XOR operation.
    """
    return bytes(x ^ y for x, y in zip(a, b))


# ============================================================================
# DES CIPHER
# ============================================================================
class DESCipher:
    """DES (Data Encryption Standard) cipher implementation.
    
    Supports ECB and CBC modes with 8-byte block size.
    """
    
    BLOCK_SIZE = 8

    @staticmethod
    def encrypt(plaintext_str: str, key_str: str, mode: str, iv_str: str = None) -> str:
        """Encrypt plaintext using DES.
        
        Args:
            plaintext_str (str): Plaintext to encrypt.
            key_str (str): Secret key (padded/truncated to 8 bytes).
            mode (str): Encryption mode ('ECB' or 'CBC').
            iv_str (str, optional): Initialization vector for CBC mode.
            
        Returns:
            str: Ciphertext as uppercase hex string.
        """
        key = key_str.encode()[:8].ljust(8, b'\0') 
        plaintext = plaintext_str.encode() if isinstance(plaintext_str, str) else plaintext_str
        round_keys = generate_keys(key.hex())

        iv = b''
        if mode != 'ECB':
            iv = iv_str.encode()[:8].ljust(8, b'\0') if iv_str else os.urandom(8)

        padded_text = pad_pkcs7(plaintext, 8)
        blocks = [padded_text[i:i+8] for i in range(0, len(padded_text), 8)]

        cipher_blocks = []
        prev_block = iv

        for block in blocks:
            if mode == 'ECB':
                enc = des_block_process(block.hex(), round_keys, 'encrypt')
                cipher_blocks.append(bytes.fromhex(enc))
            elif mode == 'CBC':
                xor_block = xor_bytes(block, prev_block)
                enc = des_block_process(xor_block.hex(), round_keys, 'encrypt')
                cipher_block = bytes.fromhex(enc)
                cipher_blocks.append(cipher_block)
                prev_block = cipher_block

        return (iv + b"".join(cipher_blocks)).hex().upper()

    @staticmethod
    def decrypt(ciphertext_hex: str, key_str: str, mode: str, iv_str: str = None) -> str:
        """Decrypt ciphertext using DES.
        
        Args:
            ciphertext_hex (str): Ciphertext as hex string.
            key_str (str): Secret key (padded/truncated to 8 bytes).
            mode (str): Decryption mode ('ECB' or 'CBC').
            iv_str (str, optional): Initialization vector for CBC mode.
            
        Returns:
            str: Decrypted plaintext.
        """
        key = key_str.encode()[:8].ljust(8, b'\0')
        data = bytes.fromhex(ciphertext_hex)
        round_keys = generate_keys(key.hex())

        if mode != 'ECB':
            iv = data[:8]
            ciphertext = data[8:]
        else:
            ciphertext = data
            iv = b''

        blocks = [ciphertext[i:i+8] for i in range(0, len(ciphertext), 8)]
        plain_blocks = []
        prev_block = iv

        for block in blocks:
            if mode == 'ECB':
                dec = des_block_process(block.hex(), round_keys, 'decrypt')
                plain_blocks.append(bytes.fromhex(dec))
            elif mode == 'CBC':
                dec = des_block_process(block.hex(), round_keys, 'decrypt')
                dec_bytes = bytes.fromhex(dec)
                plain_blocks.append(xor_bytes(dec_bytes, prev_block))
                prev_block = block

        return unpad_pkcs7(b"".join(plain_blocks)).decode(errors='ignore')


# ============================================================================
# AES CIPHER
# ============================================================================
class AESCipher:
    """AES (Advanced Encryption Standard) cipher implementation.
    
    Supports ECB and OFB modes with 16-byte block size.
    """
    
    BLOCK_SIZE = 16

    @staticmethod
    def encrypt(plaintext_str: str, key_str: str, mode: str, iv_str: str = None) -> str:
        """Encrypt plaintext using AES.
        
        Args:
            plaintext_str (str): Plaintext to encrypt.
            key_str (str): Secret key (padded/truncated to 16 bytes).
            mode (str): Encryption mode ('ECB' or 'OFB').
            iv_str (str, optional): Initialization vector for OFB mode.
            
        Returns:
            str: Ciphertext as uppercase hex string.
        """
        key = key_str.encode()[:16].ljust(16, b'\0')
        plaintext = plaintext_str.encode() if isinstance(plaintext_str, str) else plaintext_str
        round_keys = aes_key_expansion(key)

        iv = b''
        if mode != 'ECB':
            iv = iv_str.encode()[:16].ljust(16, b'\0') if iv_str else os.urandom(16)

        padded_text = pad_pkcs7(plaintext, 16)
        blocks = [padded_text[i:i+16] for i in range(0, len(padded_text), 16)]

        cipher_blocks = []
        prev_block = iv

        for block in blocks:
            if mode == 'ECB':
                enc = aes_encrypt_block(block, round_keys)
                cipher_blocks.append(enc)
            elif mode == 'OFB':
                enc_iv = aes_encrypt_block(prev_block, round_keys)
                cipher_block = xor_bytes(block, enc_iv)
                cipher_blocks.append(cipher_block)
                prev_block = enc_iv

        return (iv + b"".join(cipher_blocks)).hex().upper()

    @staticmethod
    def decrypt(ciphertext_hex: str, key_str: str, mode: str, iv_str: str = None) -> str:
        """Decrypt ciphertext using AES.
        
        Args:
            ciphertext_hex (str): Ciphertext as hex string.
            key_str (str): Secret key (padded/truncated to 16 bytes).
            mode (str): Decryption mode ('ECB' or 'OFB').
            iv_str (str, optional): Initialization vector for OFB mode.
            
        Returns:
            str: Decrypted plaintext.
        """
        key = key_str.encode()[:16].ljust(16, b'\0')
        data = bytes.fromhex(ciphertext_hex)
        round_keys = aes_key_expansion(key)

        if mode != 'ECB':
            iv = data[:16]
            ciphertext = data[16:]
        else:
            ciphertext = data
            iv = b''

        blocks = [ciphertext[i:i+16] for i in range(0, len(ciphertext), 16)]
        plain_blocks = []
        prev_block = iv

        for block in blocks:
            if mode == 'ECB':
                dec = aes_decrypt_block(block, round_keys)
                plain_blocks.append(dec)
            elif mode == 'OFB':
                enc_iv = aes_encrypt_block(prev_block, round_keys)
                plain_block = xor_bytes(block, enc_iv)
                plain_blocks.append(plain_block)
                prev_block = enc_iv

        return unpad_pkcs7(b"".join(plain_blocks)).decode(errors='ignore')