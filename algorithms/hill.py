from math import gcd

alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"


# 1. Calculate Determinant
def determinant(key):
    a, b = key[0]
    c, d = key[1]

    det = (a * d - b * c) % 26

    if gcd(det, 26) != 1:
        raise ValueError("Invalid key")

    return det


# 2. Calculate Inverse Matrix
def inverse_matrix(key):
    a, b = key[0]
    c, d = key[1]

    det = determinant(key)

    # Find Modular Inverse
    for number in range(1, 26):
        if (det * number) % 26 == 1:
            det_inverse = number
            break

    # Adjugate and Inverse Matrix
    return [
        [(d * det_inverse) % 26, (-b * det_inverse) % 26],
        [(-c * det_inverse) % 26, (a * det_inverse) % 26]
    ]


# 3. Matrix Multiplication
def transform(text, matrix):
    result = ""

    a, b = matrix[0]
    c, d = matrix[1]

    for i in range(0, len(text), 2):

        # Convert letters to numbers
        x = alphabet.index(text[i])
        y = alphabet.index(text[i + 1])

        # Matrix Multiplication
        first = (a * x + b * y) % 26
        second = (c * x + d * y) % 26

        # Convert numbers to letters
        result += alphabet[first] + alphabet[second]

    return result


# 4. Encryption
def encrypt(text, key):
    determinant(key)

    text = text.upper().replace(" ", "")

    if len(text) % 2 == 1:
        text += "X"

    return transform(text, key)


# 5. Decryption
def decrypt(text, key):
    text = text.upper().replace(" ", "")

    if len(text) % 2 == 1:
        raise ValueError("Ciphertext must have even length")

    return transform(text, inverse_matrix(key))


# Main Program
key = [[3, 3], [2, 5]]

text = "HELP"

encrypted = encrypt(text, key)
decrypted = decrypt(encrypted, key)

print("Original Text:", text)
print("Determinant:", determinant(key))
print("Inverse Matrix:", inverse_matrix(key))
print("Encrypted Text:", encrypted)
print("Decrypted Text:", decrypted)
