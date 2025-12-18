"""Manual DES implementation helpers used by the project.

Provides constants and helper functions for a simplified DES demo
implementation: bit permutations, key schedule, and block process.

Note: This file uses a reduced S-Box set for demonstration; replace
with full DES S-Boxes for production/accurate cryptographic use.
"""

# Initial Permutation (IP)
IP = [58, 50, 42, 34, 26, 18, 10, 2, 60, 52, 44, 36, 28, 20, 12, 4,
      62, 54, 46, 38, 30, 22, 14, 6, 64, 56, 48, 40, 32, 24, 16, 8,
      57, 49, 41, 33, 25, 17, 9, 1, 59, 51, 43, 35, 27, 19, 11, 3,
      61, 53, 45, 37, 29, 21, 13, 5, 63, 55, 47, 39, 31, 23, 15, 7]

# Final Permutation (inverse of IP)
FP = [40, 8, 48, 16, 56, 24, 64, 32, 39, 7, 47, 15, 55, 23, 63, 31,
      38, 6, 46, 14, 54, 22, 62, 30, 37, 5, 45, 13, 53, 21, 61, 29,
      36, 4, 44, 12, 52, 20, 60, 28, 35, 3, 43, 11, 51, 19, 59, 27,
      34, 2, 42, 10, 50, 18, 58, 26, 33, 1, 41, 9, 49, 17, 57, 25]

# Expansion P-box
E = [32, 1, 2, 3, 4, 5, 4, 5, 6, 7, 8, 9,
     8, 9, 10, 11, 12, 13, 12, 13, 14, 15, 16, 17,
     16, 17, 18, 19, 20, 21, 20, 21, 22, 23, 24, 25,
     24, 25, 26, 27, 28, 29, 28, 29, 30, 31, 32, 1]

# Permutation P
P = [16, 7, 20, 21, 29, 12, 28, 17, 1, 15, 23, 26, 5, 18, 31, 10,
     2, 8, 24, 14, 32, 27, 3, 9, 19, 13, 30, 6, 22, 11, 4, 25]

# S-boxes (Substitution boxes) - DES defines 8 S-Boxes.
# For brevity this demo reuses a single S-Box replicated 8 times.
# Replace with the full DES S-Boxes for correctness.
S_BOX = [
    # S1
    [[14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7],
     [0, 15, 7, 4, 14, 2, 13, 1, 10, 6, 12, 11, 9, 5, 3, 8],
     [4, 1, 14, 8, 13, 6, 2, 11, 15, 12, 9, 7, 3, 10, 5, 0],
     [15, 12, 8, 2, 4, 9, 1, 7, 5, 11, 3, 14, 10, 0, 6, 13]]
]

# Replicate the single demo S-Box to provide 8 boxes for the round
S_BOX = S_BOX * 8

# Key Schedule Tables (PC1, PC2, SHIFTS)
PC1 = [57, 49, 41, 33, 25, 17, 9, 1, 58, 50, 42, 34, 26, 18, 10, 2,
       59, 51, 43, 35, 27, 19, 11, 3, 60, 52, 44, 36, 63, 55, 47, 39,
       31, 23, 15, 7, 62, 54, 46, 38, 30, 22, 14, 6, 61, 53, 45, 37,
       29, 21, 13, 5, 28, 20, 12, 4]

PC2 = [14, 17, 11, 24, 1, 5, 3, 28, 15, 6, 21, 10, 23, 19, 12, 4,
       26, 8, 16, 7, 27, 20, 13, 2, 41, 52, 31, 37, 47, 55, 30, 40,
       51, 45, 33, 48, 44, 49, 39, 56, 34, 53, 46, 42, 50, 36, 29, 32]

SHIFTS = [1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1]


# --- Helper bit/format functions ---
def hex2bin(s: str) -> str:
    """Convert a hexadecimal string to a 64-bit binary string.

    Args:
        s: Hex string (without 0x prefix).

    Returns:
        64-character binary string.
    """
    return bin(int(s, 16))[2:].zfill(64)


def bin2hex(s: str) -> str:
    """Convert a binary string to a 16-character uppercase hex string."""
    return hex(int(s, 2))[2:].zfill(16).upper()


def bin2dec(binary: str) -> int:
    """Convert a binary string to an integer."""
    return int(binary, 2)


def permute(bits: str, table: list, n: int) -> str:
    """Apply a permutation table to a bit string.

    Args:
        bits: Input bit string.
        table: Permutation table (1-based indices).
        n: Number of output bits to produce.
    """
    out = []
    for i in range(n):
        out.append(bits[table[i] - 1])
    return ''.join(out)


def shift_left(bits: str, count: int) -> str:
    """Perform a circular left shift on a bit string by `count` positions."""
    for _ in range(count):
        bits = bits[1:] + bits[0]
    return bits


def xor(a: str, b: str) -> str:
    """XOR two equal-length bit-strings and return the result as a string."""
    return ''.join('0' if a[i] == b[i] else '1' for i in range(len(a)))

# --- QUY TRÌNH TẠO KHÓA CON ---
def generate_keys(key_hex: str) -> list:
    """Generate 16 round keys from a 64-bit hex key.

    Args:
        key_hex: Hex representation of the 64-bit key.

    Returns:
        List of 16 round keys as bit-strings (48 bits each).
    """
    key_bin = bin(int(key_hex, 16))[2:].zfill(64)
    key_bin = permute(key_bin, PC1, 56)

    left = key_bin[0:28]
    right = key_bin[28:56]

    round_keys = []
    for i in range(16):
        left = shift_left(left, SHIFTS[i])
        right = shift_left(right, SHIFTS[i])
        combined = left + right
        round_key = permute(combined, PC2, 48)
        round_keys.append(round_key)
    return round_keys

# --- QUY TRÌNH MÃ HÓA/GIẢI MÃ KHỐI ---
def des_block_process(block_hex: str, round_keys: list, mode: str = 'encrypt') -> str:
    """Process a single 64-bit DES block.

    Args:
        block_hex: 16-character hex string for the block.
        round_keys: List of 16 round keys (48-bit bit-strings).
        mode: 'encrypt' or 'decrypt'.

    Returns:
        Hex string (16 chars) of the processed block.
    """
    block_bin = hex2bin(block_hex)
    block_bin = permute(block_bin, IP, 64)

    left = block_bin[0:32]
    right = block_bin[32:64]

    if mode == 'decrypt':
        round_keys = round_keys[::-1]

    for i in range(16):
        left_prev = left
        left = right

        # Feistel function
        expanded_right = permute(right, E, 48)
        xor_res = xor(expanded_right, round_keys[i])

        # S-Box substitution (48 -> 32 bits)
        sbox_out = []
        for j in range(8):
            chunk = xor_res[j*6:(j+1)*6]
            row = bin2dec(chunk[0] + chunk[5])
            col = bin2dec(chunk[1:5])
            val = S_BOX[j][row][col]
            sbox_out.append(bin(val)[2:].zfill(4))

        sbox_str = ''.join(sbox_out)
        sbox_res = permute(sbox_str, P, 32)

        right = xor(left_prev, sbox_res)

    combined = right + left
    cipher_bin = permute(combined, FP, 64)
    return bin2hex(cipher_bin)