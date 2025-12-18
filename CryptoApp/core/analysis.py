"""Text analysis and cryptanalysis utilities.

Provides tools for analyzing English text, calculating cryptographic metrics,
and scoring potential plaintexts from cryptanalysis attacks.
"""

import math
from collections import Counter


class TextAnalyzer:
    """Analyzer for English text and cryptanalysis scoring."""

    # Common English words for basic word frequency scoring
    COMMON_WORDS = {
        "the", "be", "to", "of", "and", "a", "in", "that", "have", "i",
        "it", "for", "not", "on", "with", "he", "as", "you", "do", "at",
        "this", "but", "his", "by", "from", "they", "we", "say", "her",
        "she", "or", "an", "will", "my", "one", "all", "would", "there",
        "their", "what", "so", "up", "out", "if", "about", "who", "get",
        "which", "go", "me", "when", "make", "can", "like", "time", "no",
        "just", "him", "know", "take", "people", "into", "year", "your",
        "good", "some", "could", "them", "see", "other", "than", "then",
        "now", "look", "only", "come", "its", "over", "think", "also",
        "back", "after", "use", "two", "how", "our", "work", "first",
        "well", "way", "even", "new", "want", "because", "any", "these",
        "give", "day", "most", "us"
    }

    # English letter frequency distribution (A-Z)
    # Source: Wikipedia - Letter frequency
    ENGLISH_LETTER_FREQS = [
        0.08167, 0.01492, 0.02782, 0.04253, 0.12702, 0.02228, 0.02015,  # A-G
        0.06094, 0.06966, 0.00153, 0.00772, 0.04025, 0.02406, 0.06749,  # H-N
        0.07507, 0.01929, 0.00095, 0.05987, 0.06327, 0.09056, 0.02758,  # O-U
        0.00978, 0.02360, 0.00150, 0.01974, 0.00074                     # V-Z
    ]

    # Standard Index of Coincidence for English
    EXPECTED_IC = 0.0667

    @staticmethod
    def score_english_probability(text):
        """Score text based on common English words found.

        Counts how many words in the text match a dictionary of common
        English words. Higher scores indicate better English matches.

        Args:
            text (str): Text to analyze.

        Returns:
            int: Count of matched common words.
        """
        words = text.lower().split()
        if not words:
            return 0

        score = 0
        for word in words:
            # Remove non-alphabetic characters attached to words
            clean_word = "".join(filter(str.isalpha, word))
            if clean_word in TextAnalyzer.COMMON_WORDS:
                score += 1

        return score

    @staticmethod
    def calculate_ic(text):
        """Calculate Index of Coincidence (IC) for a text.

        IC is a measure of how likely two randomly selected letters in
        the text are the same. High IC (~0.067) suggests English text.

        Formula: IC = sum(fi * (fi-1)) / (N * (N-1))
                 where fi = frequency of letter i, N = text length

        Args:
            text (str): Text to analyze.

        Returns:
            float: Index of Coincidence value (0.0 to 1.0).
        """
        text = "".join(filter(str.isalpha, text)).upper()
        n = len(text)
        if n <= 1:
            return 0.0

        counts = Counter(text)
        numerator = sum(v * (v - 1) for v in counts.values())
        denominator = n * (n - 1)
        return numerator / denominator

    @staticmethod
    def chi_squared_score(text):
        """Calculate chi-squared statistic for text vs. English distribution.

        Compares letter frequency distribution in text against standard
        English frequencies. Lower scores indicate better matches.

        Formula: χ² = sum((Observed - Expected)² / Expected)

        Args:
            text (str): Text to analyze.

        Returns:
            float: Chi-squared score (lower is better).
        """
        text = "".join(filter(str.isalpha, text)).upper()
        n = len(text)
        if n == 0:
            return 9999.0

        counts = Counter(text)
        chi_sq = 0.0

        for i, char_code in enumerate(range(ord('A'), ord('Z') + 1)):
            char = chr(char_code)
            observed = counts.get(char, 0)
            expected = TextAnalyzer.ENGLISH_LETTER_FREQS[i] * n

            if expected > 0:
                chi_sq += ((observed - expected) ** 2) / expected

        return chi_sq


class NgramScore:
    """N-gram based scoring for cryptanalysis.

    Loads n-gram frequencies from a file and scores text based on
    how common its n-grams are in English.
    """

    def __init__(self, ngram_file):
        """Initialize with n-gram frequency data.

        Args:
            ngram_file (str): Path to file containing n-grams and frequencies.
                             Format: each line has "NGRAM COUNT"

        Raises:
            FileNotFoundError: If ngram_file doesn't exist.
        """
        self.ngrams = {}
        self.L = 0  # n-gram length
        self.N = 0  # total count

        try:
            with open(ngram_file, 'r', encoding='utf-8') as f:
                for line in f:
                    parts = line.split()
                    if len(parts) >= 2:
                        key = parts[0]
                        count = int(parts[1])
                        self.ngrams[key] = count
                        self.L = len(key)

            self.N = sum(self.ngrams.values())

            if self.N == 0:
                raise ValueError("No n-grams loaded from file")

            # Convert to log probabilities to avoid underflow
            # log(P) = log(count/N) = log(count) - log(N)
            for key in self.ngrams.keys():
                self.ngrams[key] = math.log10(float(self.ngrams[key]) / self.N)

            # Floor value for n-grams not in dictionary
            self.floor = math.log10(0.01 / self.N)

        except FileNotFoundError:
            print(f"ERROR: N-gram file not found: {ngram_file}")
            self.ngrams = {}
            self.floor = -99999

    def score(self, text):
        """Score text based on n-gram frequency.

        Extracts all n-grams from the text and sums their log probabilities.
        Higher (less negative) scores indicate more English-like text.

        Args:
            text (str): Text to score.

        Returns:
            float: Sum of log probabilities of all n-grams.
        """
        score = 0
        # Extract only alphabetic characters
        clean_text = "".join(filter(str.isalpha, text)).upper()

        if self.L == 0:
            return score

        for i in range(len(clean_text) - self.L + 1):
            s = clean_text[i : i + self.L]
            if s in self.ngrams:
                score += self.ngrams[s]
            else:
                score += self.floor

        return score