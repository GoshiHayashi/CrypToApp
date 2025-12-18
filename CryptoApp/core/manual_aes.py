"""AES (Advanced Encryption Standard) manual implementation.

This module provides a pure Python implementation of the AES-128 encryption
algorithm, including key expansion, encryption operations, and helper functions.

Reference: NIST FIPS 197 (AES Standard)
"""

# ============================================================================
# AES CONSTANTS
# ============================================================================

# S-Box (Substitution Box) - Standard AES S-Box
# Used in SubBytes transformation
S_BOX = [
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
]

# Inverse S-Box - Used in InvSubBytes transformation
INV_S_BOX = [
    0x52, 0x09, 0x6a, 0xd5, 0x30, 0x36, 0xa5, 0x38, 0xbf, 0x40, 0xa3, 0x9e, 0x81, 0xf3, 0xd7, 0xfb,
    0x7c, 0xe3, 0x39, 0x82, 0x9b, 0x2f, 0xff, 0x87, 0x34, 0x8e, 0x43, 0x44, 0xc4, 0xde, 0xe9, 0xcb,
    0x54, 0x7b, 0x94, 0x32, 0xa6, 0xc2, 0x23, 0x3d, 0xee, 0x4c, 0x95, 0x0b, 0x42, 0xfa, 0xc3, 0x4e,
    0x08, 0x2e, 0xa1, 0x66, 0x28, 0xd9, 0x24, 0xb2, 0x76, 0x5b, 0xa2, 0x49, 0x6d, 0x8b, 0xd1, 0x25,
    0x72, 0xf8, 0xf6, 0x64, 0x86, 0x68, 0x98, 0x16, 0xd4, 0xa4, 0x5c, 0xcc, 0x5d, 0x65, 0xb6, 0x92,
    0x6c, 0x70, 0x48, 0x50, 0xfd, 0xed, 0xb9, 0xda, 0x5e, 0x15, 0x46, 0x57, 0xa7, 0x8d, 0x9d, 0x84,
    0x90, 0xd8, 0xab, 0x00, 0x8c, 0xbc, 0xd3, 0x0a, 0xf7, 0xe4, 0x58, 0x05, 0xb8, 0xb3, 0x45, 0x06,
    0xd0, 0x2c, 0x1e, 0x8f, 0xca, 0x3f, 0x0f, 0x02, 0xc1, 0xaf, 0xbd, 0x03, 0x01, 0x13, 0x8a, 0x6b,
    0x3a, 0x91, 0x11, 0x41, 0x4f, 0x67, 0xdc, 0xea, 0x97, 0xf2, 0xcf, 0xce, 0xf0, 0xb4, 0xe6, 0x73,
    0x96, 0xac, 0x74, 0x22, 0xe7, 0xad, 0x35, 0x85, 0xe2, 0xf9, 0x37, 0xe8, 0x1c, 0x75, 0xdf, 0x6e,
    0x47, 0xf1, 0x1a, 0x71, 0x1d, 0x29, 0xc5, 0x89, 0x6f, 0xb7, 0x62, 0x0e, 0xaa, 0x18, 0xbe, 0x1b,
    0xfc, 0x56, 0x3e, 0x7b, 0xc6, 0x97, 0xf2, 0xb4, 0xab, 0xcd, 0x2f, 0x8c, 0xfc, 0x56, 0x3e, 0x7b,
    0xc5, 0xf9, 0x63, 0xb0, 0x77, 0xad, 0x80, 0x82, 0xec, 0xdf, 0xdd, 0xd8, 0xe8, 0xc6, 0xc5, 0xd9,
    0x6d, 0x55, 0xf2, 0xb6, 0x32, 0x53, 0x84, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb,
    0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf, 0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9,
    0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8, 0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6,
]

# Round Constants (Rcon) - Used in key expansion
R_CON = [
    0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40,
    0x80, 0x1b, 0x36, 0x6c, 0xd8, 0xab, 0x4d, 0x9a,
    0x2f, 0x5e, 0xbc, 0x63, 0xc6, 0x97, 0x35, 0x6a,
    0xd4, 0xb3, 0x7d, 0xfa, 0xef, 0xc5, 0x91, 0x39,
]

# ============================================================================
# HELPER FUNCTIONS
# ============================================================================


def xtime(a: int) -> int:
    """Multiply by 2 in Galois Field GF(2^8).

    Performs multiplication by x in GF(2^8) with reduction polynomial
    x^8 + x^4 + x^3 + x + 1.

    Args:
        a (int): Byte value (0-255).

    Returns:
        int: Result of x*a in GF(2^8).
    """
    return (((a << 1) ^ 0x1B) & 0xFF) if (a & 0x80) else (a << 1)


def mix_single_column(column: list) -> None:
    """Apply MixColumns transformation to a single column.

    Performs the column mixing operation in-place using Galois Field arithmetic.

    Args:
        column (list): 4-byte column to transform.
    """
    t = column[0] ^ column[1] ^ column[2] ^ column[3]
    u = column[0]
    column[0] ^= t ^ xtime(column[0] ^ column[1])
    column[1] ^= t ^ xtime(column[1] ^ column[2])
    column[2] ^= t ^ xtime(column[2] ^ column[3])
    column[3] ^= t ^ xtime(column[3] ^ u)


def gmul(a: int, b: int) -> int:
    """Multiply two numbers in Galois Field GF(2^8).
    
    Performs multiplication in GF(2^8) for use in InvMixColumns.
    
    Args:
        a (int): First byte value (0-255).
        b (int): Second byte value (0-255).
    
    Returns:
        int: Result of a*b in GF(2^8).
    """
    p = 0
    for _ in range(8):
        if b & 1:
            p ^= a
        hi_bit_set = a & 0x80
        a <<= 1
        if hi_bit_set:
            a ^= 0x1b
        b >>= 1
    return p & 0xff


def inv_mix_single_column(column: list) -> None:
    """Apply InvMixColumns transformation to a single column.
    
    Inverse of MixColumns operation using Galois Field arithmetic.
    
    Args:
        column (list): 4-byte column to transform in-place.
    """
    a0, a1, a2, a3 = column[0], column[1], column[2], column[3]
    column[0] = gmul(a0, 0x0e) ^ gmul(a1, 0x0b) ^ gmul(a2, 0x0d) ^ gmul(a3, 0x09)
    column[1] = gmul(a0, 0x09) ^ gmul(a1, 0x0e) ^ gmul(a2, 0x0b) ^ gmul(a3, 0x0d)
    column[2] = gmul(a0, 0x0d) ^ gmul(a1, 0x09) ^ gmul(a2, 0x0e) ^ gmul(a3, 0x0b)
    column[3] = gmul(a0, 0x0b) ^ gmul(a1, 0x0d) ^ gmul(a2, 0x09) ^ gmul(a3, 0x0e)


# ============================================================================
# KEY EXPANSION
# ============================================================================


def aes_key_expansion(key: bytes) -> list:
    """Expand 128-bit AES key into 11 round keys.

    Generates the key schedule for AES-128 encryption. Produces 176 bytes
    organized as 11 round keys of 16 bytes each.

    Args:
        key (bytes): 128-bit (16-byte) encryption key.

    Returns:
        list: List of 11 round keys, each 16 bytes.

    Reference: NIST FIPS 197, Section 5.2
    """
    key_symbols = [x for x in key]

    # Generate 176 bytes total (11 rounds × 16 bytes per round)
    while len(key_symbols) < 176:
        temp = key_symbols[-4:]

        # Every 16th byte, apply RotWord, SubBytes, and Rcon
        if len(key_symbols) % 16 == 0:
            # RotWord: rotate left (temp[1:] + temp[:1])
            temp = [S_BOX[b] for b in (temp[1:] + temp[:1])]
            # Apply Rcon
            temp[0] ^= R_CON[len(key_symbols) // 16]

        # XOR with 16 bytes ago
        for i in range(4):
            key_symbols.append(key_symbols[-16] ^ temp[i])

    # Split into 11 round keys (16 bytes each)
    return [key_symbols[i : i + 16] for i in range(0, len(key_symbols), 16)]


# ============================================================================
# AES ENCRYPTION
# ============================================================================


def aes_encrypt_block(block: bytes, round_keys: list) -> bytes:
    """Encrypt a single 128-bit AES block.
    
    Args:
        block (bytes): 16-byte plaintext block.
        round_keys (list): 11 round keys from key expansion.
    
    Returns:
        bytes: 16-byte ciphertext block.
    """
    # Convert bytes to 4x4 state matrix (column-major order)
    state = [list(block[i : i + 4]) for i in range(0, 16, 4)]

    # Initial round: AddRoundKey with round key 0
    for r in range(4):
        for c in range(4):
            state[r][c] ^= round_keys[0][r * 4 + c]

    # Main rounds (1-9): SubBytes → ShiftRows → MixColumns → AddRoundKey
    for round_num in range(1, 10):
        # SubBytes: Apply S-Box substitution
        for r in range(4):
            for c in range(4):
                state[r][c] = S_BOX[state[r][c]]

        # ShiftRows: Rotate rows by increasing offsets
        state[1] = state[1][1:] + state[1][:1]  # Rotate left by 1
        state[2] = state[2][2:] + state[2][:2]  # Rotate left by 2
        state[3] = state[3][3:] + state[3][:3]  # Rotate left by 3

        # MixColumns: Column mixing transformation
        for col in range(4):
            mix_single_column(state[col])

        # AddRoundKey: XOR with current round key
        for r in range(4):
            for c in range(4):
                state[r][c] ^= round_keys[round_num][r * 4 + c]

    # Final round (10): SubBytes → ShiftRows → AddRoundKey (NO MixColumns)
    for r in range(4):
        for c in range(4):
            state[r][c] = S_BOX[state[r][c]]

    state[1] = state[1][1:] + state[1][:1]
    state[2] = state[2][2:] + state[2][:2]
    state[3] = state[3][3:] + state[3][:3]

    for r in range(4):
        for c in range(4):
            state[r][c] ^= round_keys[10][r * 4 + c]

    # Convert state matrix back to bytes (flattened)
    output = []
    for r in range(4):
        for c in range(4):
            output.append(state[r][c])

    return bytes(output)


def aes_decrypt_block(block: bytes, round_keys: list) -> bytes:
    """Decrypt a single 128-bit AES block.
    
    Args:
        block (bytes): 16-byte ciphertext block.
        round_keys (list): 11 round keys from key expansion.
    
    Returns:
        bytes: 16-byte plaintext block.
    """
    # Convert bytes to 4x4 state matrix (column-major order)
    state = [list(block[i : i + 4]) for i in range(0, 16, 4)]

    # Initial round: AddRoundKey with round key 10 (last round key)
    for r in range(4):
        for c in range(4):
            state[r][c] ^= round_keys[10][r * 4 + c]

    # Main rounds (9-1): InvShiftRows → InvSubBytes → AddRoundKey → InvMixColumns
    for round_num in range(9, 0, -1):
        # InvShiftRows: Rotate rows right by increasing offsets
        state[1] = state[1][-1:] + state[1][:-1]  # Rotate right by 1
        state[2] = state[2][-2:] + state[2][:-2]  # Rotate right by 2
        state[3] = state[3][-3:] + state[3][:-3]  # Rotate right by 3

        # InvSubBytes: Apply Inverse S-Box substitution
        for r in range(4):
            for c in range(4):
                state[r][c] = INV_S_BOX[state[r][c]]

        # AddRoundKey: XOR with current round key
        for r in range(4):
            for c in range(4):
                state[r][c] ^= round_keys[round_num][r * 4 + c]

        # InvMixColumns: Inverse column mixing transformation
        for col in range(4):
            inv_mix_single_column(state[col])

    # Final round: InvShiftRows → InvSubBytes → AddRoundKey (NO InvMixColumns)
    state[1] = state[1][-1:] + state[1][:-1]
    state[2] = state[2][-2:] + state[2][:-2]
    state[3] = state[3][-3:] + state[3][:-3]

    for r in range(4):
        for c in range(4):
            state[r][c] = INV_S_BOX[state[r][c]]

    for r in range(4):
        for c in range(4):
            state[r][c] ^= round_keys[0][r * 4 + c]

    # Convert state matrix back to bytes (flattened)
    output = []
    for r in range(4):
        for c in range(4):
            output.append(state[r][c])

    return bytes(output)
