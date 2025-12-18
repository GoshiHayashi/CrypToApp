"""Classical cryptography algorithms.

Provides implementations of classic cipher systems including:
- Caesar (shift) cipher
- Vigenère cipher
- Mono-alphabetic substitution cipher
"""


class ClassicalCipher:
    """Collection of classical cipher encryption/decryption methods."""

    @staticmethod
    def caesar_decrypt_char(char: str, shift: int) -> str:
        """Decrypt a single character using Caesar cipher.

        Args:
            char (str): Single character to decrypt.
            shift (int): Shift amount (0-25).

        Returns:
            str: Decrypted character. Non-alphabetic chars returned unchanged.
        """
        if not char.isalpha():
            return char
        start = ord('A') if char.isupper() else ord('a')
        return chr((ord(char) - start - shift) % 26 + start)

    @staticmethod
    def caesar_decrypt_text(text: str, shift: int) -> str:
        """Decrypt text using Caesar cipher.

        Args:
            text (str): Text to decrypt.
            shift (int): Shift amount (0-25).

        Returns:
            str: Decrypted text.

        Example:
            >>> ClassicalCipher.caesar_decrypt_text("Khoor", 3)
            'Hello'
        """
        return "".join(
            ClassicalCipher.caesar_decrypt_char(c, shift) for c in text
        )

    @staticmethod
    def caesar_encrypt_char(char: str, shift: int) -> str:
        """Encrypt a single character using Caesar cipher.

        Args:
            char (str): Single character to encrypt.
            shift (int): Shift amount (0-25).

        Returns:
            str: Encrypted character. Non-alphabetic chars returned unchanged.
        """
        if not char.isalpha():
            return char
        start = ord('A') if char.isupper() else ord('a')
        return chr((ord(char) - start + shift) % 26 + start)

    @staticmethod
    def caesar_encrypt_text(text: str, shift: int) -> str:
        """Encrypt text using Caesar cipher.

        Args:
            text (str): Text to encrypt.
            shift (int): Shift amount (0-25).

        Returns:
            str: Encrypted text.

        Example:
            >>> ClassicalCipher.caesar_encrypt_text("Hello", 3)
            'Khoor'
        """
        return "".join(
            ClassicalCipher.caesar_encrypt_char(c, shift) for c in text
        )

    @staticmethod
    def vigenere_decrypt_char(char: str, key_char: str) -> str:
        """Decrypt a single character using Vigenère cipher.

        Args:
            char (str): Character to decrypt.
            key_char (str): Key character (a-z or A-Z).

        Returns:
            str: Decrypted character.
        """
        if not char.isalpha():
            return char
        shift = ord(key_char.upper()) - ord('A')
        start = ord('A') if char.isupper() else ord('a')
        return chr((ord(char) - start - shift) % 26 + start)

    @staticmethod
    def vigenere_decrypt_text(text: str, key: str) -> str:
        """Decrypt text using Vigenère cipher.

        Args:
            text (str): Text to decrypt.
            key (str): Key word (non-empty).

        Returns:
            str: Decrypted text.

        Raises:
            ValueError: If key is empty.

        Example:
            >>> ClassicalCipher.vigenere_decrypt_text("Rijvs", "KEY")
            'Hello'
        """
        if not key:
            raise ValueError("Key cannot be empty")

        result = []
        key_index = 0
        key_upper = key.upper()

        for char in text:
            if char.isalpha():
                result.append(
                    ClassicalCipher.vigenere_decrypt_char(
                        char, key_upper[key_index % len(key)]
                    )
                )
                key_index += 1
            else:
                result.append(char)

        return "".join(result)

    @staticmethod
    def vigenere_encrypt_char(char: str, key_char: str) -> str:
        """Encrypt a single character using Vigenère cipher.

        Args:
            char (str): Character to encrypt.
            key_char (str): Key character (a-z or A-Z).

        Returns:
            str: Encrypted character.
        """
        if not char.isalpha():
            return char
        shift = ord(key_char.upper()) - ord('A')
        start = ord('A') if char.isupper() else ord('a')
        return chr((ord(char) - start + shift) % 26 + start)

    @staticmethod
    def vigenere_encrypt_text(text: str, key: str) -> str:
        """Encrypt text using Vigenère cipher.

        Args:
            text (str): Text to encrypt.
            key (str): Key word (non-empty).

        Returns:
            str: Encrypted text.

        Raises:
            ValueError: If key is empty.

        Example:
            >>> ClassicalCipher.vigenere_encrypt_text("Hello", "KEY")
            'Rijvs'
        """
        if not key:
            raise ValueError("Key cannot be empty")

        result = []
        key_index = 0
        key_upper = key.upper()

        for char in text:
            if char.isalpha():
                result.append(
                    ClassicalCipher.vigenere_encrypt_char(
                        char, key_upper[key_index % len(key)]
                    )
                )
                key_index += 1
            else:
                result.append(char)

        return "".join(result)
