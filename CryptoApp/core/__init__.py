"""Core cryptography package.

Public API for importing main cryptographic utilities and analysis tools.

Example:
    from core import ClassicalCipher, ModernCipher, TextAnalyzer
"""

# Classical ciphers
try:
    from .classical import ClassicalCipher
except ImportError:
    ClassicalCipher = None

# Modern ciphers
try:
    from .modern import ModernCipher
except ImportError:
    ModernCipher = None

# Analysis tools
try:
    from .analysis import TextAnalyzer, NgramScore
except ImportError:
    TextAnalyzer = None
    NgramScore = None

__all__ = [
    'ClassicalCipher',
    'ModernCipher',
    'TextAnalyzer',
    'NgramScore',
]

__version__ = '0.1.0'
__author__ = 'Student 23520291'