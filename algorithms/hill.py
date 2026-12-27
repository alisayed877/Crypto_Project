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
```[cite: 1]

### 2. `algorithms/des.py`
```python
def to_bits(data):
    bits = []
    for byte in data:
        for digit in format(byte, "08b"):
            bits.append(int(digit))
    return bits


def to_bytes(bits):
    result = []
    for i in range(0, len(bits), 8):
        text = "".join(str(b) for b in bits[i:i + 8])
        result.append(int(text, 2))
    return bytes(result)


def perm(bits, table):
    return [bits[n - 1] for n in table]


def xor(a, b):
    return [x ^ y for x, y in zip(a, b)]


def subkeys(key):
    bits = perm(to_bits(key), PC1)
    C = bits[:28]
    D = bits[28:]
    keys = []
    for r in range(16):
        n = SH[r]
        C = C[n:] + C[:n]
        D = D[n:] + D[:n]
        keys.append(perm(C + D, PC2))
    return keys


def f(R, K):
    expanded = perm(R, E)
    x = xor(expanded, K)
    out = []
    for i in range(8):
        c = x[i * 6 : i * 6 + 6]
        row = c[0] * 2 + c[5]
        col = c[1] * 8 + c[2] * 4 + c[3] * 2 + c[4]
        value = S[i][row * 16 + col]
        for digit in format(value, "04b"):
            out.append(int(digit))
    return perm(out, P)


def block(data, key, decrypt=False, show=False):
    keys = subkeys(key)
    if decrypt:
        keys.reverse()

    bits = perm(to_bits(data), IP)
    L = bits[:32]
    R = bits[32:]
    if show:
        print("Start     L =", to_bytes(L).hex(), " R =", to_bytes(R).hex())

    for r in range(16):
        new_R = xor(L, f(R, keys[r]))
        L = R
        R = new_R
        if show:
            print(f"Round {r + 1:2}  L =", to_bytes(L).hex(), " R =", to_bytes(R).hex())

    return to_bytes(perm(R + L, FP))


def encrypt(message, key, show=False):
    n = 8 - len(message) % 8
    message = message + bytes([n]) * n
    result = b""
    for i in range(0, len(message), 8):
        result += block(message[i:i + 8], key, show=(show and i == 0))
    return result


def decrypt(ciphertext, key, show=False):
    result = b""
    for i in range(0, len(ciphertext), 8):
        result += block(ciphertext[i:i + 8], key, decrypt=True, show=(show and i == 0))
    n = result[-1]
    if n < 1 or n > 8:
        raise ValueError("Bad padding: wrong key or damaged ciphertext")
    return result[:-n]

IP = [
    58, 50, 42, 34, 26, 18, 10, 2, 60, 52, 44, 36, 28, 20, 12, 4,
    62, 54, 46, 38, 30, 22, 14, 6, 64, 56, 48, 40, 32, 24, 16, 8,
    57, 49, 41, 33, 25, 17, 9, 1, 59, 51, 43, 35, 27, 19, 11, 3,
    61, 53, 45, 37, 29, 21, 13, 5, 63, 55, 47, 39, 31, 23, 15, 7,
]

FP = [
    40, 8, 48, 16, 56, 24, 64, 32, 39, 7, 47, 15, 55, 23, 63, 31,
    38, 6, 46, 14, 54, 22, 62, 30, 37, 5, 45, 13, 53, 21, 61, 29,
    36, 4, 44, 12, 52, 20, 60, 28, 35, 3, 43, 11, 51, 19, 59, 27,
    34, 2, 42, 10, 50, 18, 58, 26, 33, 1, 41, 9, 49, 17, 57, 25,
]

E = [
    32, 1, 2, 3, 4, 5, 4, 5, 6, 7, 8, 9,
    8, 9, 10, 11, 12, 13, 12, 13, 14, 15, 16, 17,
    16, 17, 18, 19, 20, 21, 20, 21, 22, 23, 24, 25,
    24, 25, 26, 27, 28, 29, 28, 29, 30, 31, 32, 1,
]

P = [
    16, 7, 20, 21, 29, 12, 28, 17, 1, 15, 23, 26, 5, 18, 31, 10,
    2, 8, 24, 14, 32, 27, 3, 9, 19, 13, 30, 6, 22, 11, 4, 25,
]

PC1 = [
    57, 49, 41, 33, 25, 17, 9, 1, 58, 50, 42, 34, 26, 18,
    10, 2, 59, 51, 43, 35, 27, 19, 11, 3, 60, 52, 44, 36,
    63, 55, 47, 39, 31, 23, 15, 7, 62, 54, 46, 38, 30, 22,
    14, 6, 61, 53, 45, 37, 29, 21, 13, 5, 28, 20, 12, 4,
]

PC2 = [
    14, 17, 11, 24, 1, 5, 3, 28, 15, 6, 21, 10,
    23, 19, 12, 4, 26, 8, 16, 7, 27, 20, 13, 2,
    41, 52, 31, 37, 47, 55, 30, 40, 51, 45, 33, 48,
    44, 49, 39, 56, 34, 53, 46, 42, 50, 36, 29, 32,
]

SH = [
    1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1,
]

S = [
    [
        14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7,
        0, 15, 7, 4, 14, 2, 13, 1, 10, 6, 12, 11, 9, 5, 3, 8,
        4, 1, 14, 8, 13, 6, 2, 11, 15, 12, 9, 7, 3, 10, 5, 0,
        15, 12, 8, 2, 4, 9, 1, 7, 5, 11, 3, 14, 10, 0, 6, 13,
    ],
    [
        15, 1, 8, 14, 6, 11, 3, 4, 9, 7, 2, 13, 12, 0, 5, 10,
        3, 13, 4, 7, 15, 2, 8, 14, 12, 0, 1, 10, 6, 9, 11, 5,
        0, 14, 7, 11, 10, 4, 13, 1, 5, 8, 12, 6, 9, 3, 2, 15,
        13, 8, 10, 1, 3, 15, 4, 2, 11, 6, 7, 12, 0, 5, 14, 9,
    ],
    [
        10, 0, 9, 14, 6, 3, 15, 5, 1, 13, 12, 7, 11, 4, 2, 8,
        13, 7, 0, 9, 3, 4, 6, 10, 2, 8, 5, 14, 12, 11, 15, 1,
        13, 6, 4, 9, 8, 15, 3, 0, 11, 1, 2, 12, 5, 10, 14, 7,
        1, 10, 13, 0, 6, 9, 8, 7, 4, 15, 14, 3, 11, 5, 2, 12,
    ],
    [
        7, 13, 14, 3, 0, 6, 9, 10, 1, 2, 8, 5, 11, 12, 4, 15,
        13, 8, 11, 5, 6, 15, 0, 3, 4, 7, 2, 12, 1, 10, 14, 9,
        10, 6, 9, 0, 12, 11, 7, 13, 15, 1, 3, 14, 5, 2, 8, 4,
        3, 15, 0, 6, 10, 1, 13, 8, 9, 4, 5, 11, 12, 7, 2, 14,
    ],
    [
        2, 12, 4, 1, 7, 10, 11, 6, 8, 5, 3, 15, 13, 0, 14, 9,
        14, 11, 2, 12, 4, 7, 13, 1, 5, 0, 15, 10, 3, 9, 8, 6,
        4, 2, 1, 11, 10, 13, 7, 8, 15, 9, 12, 5, 6, 3, 0, 14,
        11, 8, 12, 7, 1, 14, 2, 13, 6, 15, 0, 9, 10, 4, 5, 3,
    ],
    [
        12, 1, 10, 15, 9, 2, 6, 8, 0, 13, 3, 4, 14, 7, 5, 11,
        10, 15, 4, 2, 7, 12, 9, 5, 6, 1, 13, 14, 0, 11, 3, 8,
        9, 14, 15, 5, 2, 8, 12, 3, 7, 0, 4, 10, 1, 13, 11, 6,
        4, 3, 2, 12, 9, 5, 15, 10, 11, 14, 1, 7, 6, 0, 8, 13,
    ],
    [
        4, 11, 2, 14, 15, 0, 8, 13, 3, 12, 9, 7, 5, 10, 6, 1,
        13, 0, 11, 7, 4, 9, 1, 10, 14, 3, 5, 12, 2, 15, 8, 6,
        1, 4, 11, 13, 12, 3, 7, 14, 10, 15, 6, 8, 0, 5, 9, 2,
        6, 11, 13, 8, 1, 4, 10, 7, 9, 5, 0, 15, 14, 2, 3, 12,
    ],
    [
        13, 2, 8, 4, 6, 15, 11, 1, 10, 9, 3, 14, 5, 0, 12, 7,
        1, 15, 13, 8, 10, 3, 7, 4, 12, 5, 6, 11, 0, 14, 9, 2,
        7, 11, 4, 1, 9, 12, 14, 2, 0, 6, 10, 13, 15, 3, 5, 8,
        2, 1, 14, 7, 4, 10, 8, 13, 15, 12, 9, 0, 3, 5, 6, 11,
    ],
]


def ask_key():
    while True:
        key = input("Enter the key (8 characters): ").encode()
        if len(key) == 8:
            return key
        print("The key must be exactly 8 characters. Try again.")


def menu():
    while True:
        print()
        print("===== DES =====")
        print("1. Encrypt")
        print("2. Decrypt")
        print("3. Exit")
        choice = input("Choose 1, 2 or 3: ").strip()

        if choice == "1":
            message = input("Enter the plaintext: ").encode()
            key = ask_key()
            encrypted = encrypt(message, key, show=True)
            print("Ciphertext:", encrypted.hex())

        elif choice == "2":
            text = input("Enter the ciphertext (hex): ").strip()
            key = ask_key()
            try:
                ciphertext = bytes.fromhex(text)
                if len(ciphertext) == 0 or len(ciphertext) % 8 != 0:
                    print("Error: the ciphertext must be 16, 32, 48... hex digits.")
                    continue
                print("Plaintext:", decrypt(ciphertext, key, show=True).decode())
            except ValueError:
                print("Error: wrong key or wrong ciphertext.")

        elif choice == "3":
            print("Goodbye!")
            break

        else:
            print("Please choose 1, 2 or 3.")


if __name__ == "__main__":
    menu()
```[cite: 1]

### 3. `algorithms/rsa.py`
```python
from math import gcd

# Key Generation
p = 3
q = 11

n = p * q
phi = (p - 1) * (q - 1)

# Choose e
for e in range(2, phi):
    if gcd(e, phi) == 1:
        break

# Calculate d
d = pow(e, -1, phi)

# Encryption
def encrypt(message):
    return pow(message, e, n)

# Decryption
def decrypt(cipher):
    return pow(cipher, d, n)

# Main Program
message = 4

encrypted = encrypt(message)
decrypted = decrypt(encrypted)

print("Public Key:", (e, n))
print("Private Key:", (d, n))
print("Encrypted:", encrypted)
print("Decrypted:", decrypted)
```[cite: 1]

### 4. `algorithms/aes.py`
```python
# Pure Python AES-256-GCM implementation (no crypto library).
# AES-256 uses a 32-byte key, 16-byte blocks and 14 rounds.
# GCM adds counter-mode encryption and an authentication tag.

SBOX = [
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16
]
RCON = [0x00,0x01,0x02,0x04,0x08,0x10,0x20,0x40,0x80,0x1b,0x36]

def xtime(x):
    # Multiply by x in GF(2^8), reducing with AES polynomial 0x11B.
    return ((x << 1) ^ 0x11B) & 0xFF if x & 0x80 else (x << 1)

def gf_mul(a, b):
    result = 0
    while b:
        if b & 1:
            result ^= a
        a = xtime(a)
        b >>= 1
    return result

def expand_key(key):
    if len(key) != 32:
        raise ValueError("AES-256 key must be exactly 32 bytes")
    words = [list(key[i:i+4]) for i in range(0, 32, 4)]
    for i in range(8, 60):
        temp = words[i-1][:]
        if i % 8 == 0:
            temp = temp[1:] + temp[:1]
            temp = [SBOX[x] for x in temp]
            temp[0] ^= RCON[i // 8]
        elif i % 8 == 4:
            temp = [SBOX[x] for x in temp]
        words.append([words[i-8][j] ^ temp[j] for j in range(4)])
    return [sum(words[r*4:r*4+4], []) for r in range(15)]

def add_round_key(state, round_key):
    return [state[i] ^ round_key[i] for i in range(16)]

def sub_bytes(state):
    return [SBOX[x] for x in state]

def shift_rows(s):
    # State is stored column by column.
    return [s[0],s[5],s[10],s[15], s[4],s[9],s[14],s[3],
            s[8],s[13],s[2],s[7], s[12],s[1],s[6],s[11]]

def mix_columns(s):
    out = s[:]
    for c in range(4):
        i = 4*c; a,b,d,e = s[i:i+4]
        out[i]   = gf_mul(a,2) ^ gf_mul(b,3) ^ d ^ e
        out[i+1] = a ^ gf_mul(b,2) ^ gf_mul(d,3) ^ e
        out[i+2] = a ^ b ^ gf_mul(d,2) ^ gf_mul(e,3)
        out[i+3] = gf_mul(a,3) ^ b ^ d ^ gf_mul(e,2)
    return out

def aes_encrypt_block(block, round_keys):
    if len(block) != 16:
        raise ValueError("AES block must be 16 bytes")
    state = add_round_key(list(block), round_keys[0])
    for rnd in range(1, 14):
        state = add_round_key(mix_columns(shift_rows(sub_bytes(state))), round_keys[rnd])
    state = add_round_key(shift_rows(sub_bytes(state)), round_keys[14])
    return bytes(state)

def xor16(a, b):
    return bytes(x ^ y for x, y in zip(a, b))

def ghash_multiply(x, y):
    z = 0; v = int.from_bytes(y, "big"); value = int.from_bytes(x, "big")
    for bit in range(128):
        if (value >> (127-bit)) & 1:
            z ^= v
        v = (v >> 1) ^ (0xE1000000000000000000000000000000 if v & 1 else 0)
    return z.to_bytes(16, "big")

def ghash(h, aad, ciphertext):
    y = bytes(16)
    def absorb(data, current):
        for pos in range(0, len(data), 16):
            block = data[pos:pos+16].ljust(16, b"\0")
            current = ghash_multiply(xor16(current, block), h)
        return current
    y = absorb(aad, y)
    y = absorb(ciphertext, y)
    lengths = (len(aad)*8).to_bytes(8, "big") + (len(ciphertext)*8).to_bytes(8, "big")
    return ghash_multiply(xor16(y, lengths), h)

def increment_counter(counter):
    value = (int.from_bytes(counter[12:], "big") + 1) & 0xFFFFFFFF
    return counter[:12] + value.to_bytes(4, "big")

def gcm_crypt(round_keys, nonce, data):
    if len(nonce) != 12:
        raise ValueError("This implementation requires a 96-bit nonce")
    j0 = nonce + b"\0\0\0\1"
    counter = j0; output = bytearray()
    for pos in range(0, len(data), 16):
        counter = increment_counter(counter)
        stream = aes_encrypt_block(counter, round_keys)
        chunk = data[pos:pos+16]
        output.extend(a ^ b for a, b in zip(chunk, stream))
    return bytes(output), j0

def encrypt_gcm(plaintext, key, nonce, aad=b""):
    round_keys = expand_key(key)
    h = aes_encrypt_block(bytes(16), round_keys)
    ciphertext, j0 = gcm_crypt(round_keys, nonce, plaintext)
    tag = xor16(aes_encrypt_block(j0, round_keys), ghash(h, aad, ciphertext))
    return ciphertext, tag

def decrypt_gcm(ciphertext, key, nonce, tag, aad=b""):
    round_keys = expand_key(key)
    h = aes_encrypt_block(bytes(16), round_keys)
    j0 = nonce + b"\0\0\0\1"
    expected = xor16(aes_encrypt_block(j0, round_keys), ghash(h, aad, ciphertext))
    if len(tag) != 16 or not __import__("hmac").compare_digest(expected, tag):
        raise ValueError("Authentication failed: ciphertext, key, nonce or AAD was changed")
    plaintext, _ = gcm_crypt(round_keys, nonce, ciphertext)
    return plaintext

# Demonstration: AES-256-GCM with authenticated header (AAD).
key = bytes(range(32))                 # 256-bit key (32 bytes)
nonce = bytes(range(12))               # 96-bit nonce (12 bytes)
header = b"CIPHERLAB | AES-256-GCM"      # authenticated, not encrypted
message = b"HELLO - secure evidence"

ciphertext, tag = encrypt_gcm(message, key, nonce, header)
recovered = decrypt_gcm(ciphertext, key, nonce, tag, header)
print("AES-256-GCM ciphertext:", ciphertext.hex())
print("Authentication tag:", tag.hex())
print("Recovered plaintext:", recovered.decode())

# Tamper test: changing one ciphertext bit must fail authentication.
try:
    altered = bytes([ciphertext[0] ^ 1]) + ciphertext[1:]
    decrypt_gcm(altered, key, nonce, tag, header)
except ValueError as error:
    print("Tampering detected:", error)
```[cite: 1]

### 5. `algorithms/hashing.py`
```python
import math

LIMIT = 2 ** 32


def rotate_right(x, n):
    return ((x >> n) | (x << (32 - n))) % LIMIT


def rotate_left(x, n):
    return ((x << n) | (x >> (32 - n))) % LIMIT


def first_primes(count):
    primes = []
    n = 2
    while len(primes) < count:
        if all(n % p != 0 for p in primes):
            primes.append(n)
        n += 1
    return primes


def fraction(x):
    return int((x - int(x)) * LIMIT)


def add_padding(data, order):
    length = len(data) * 8
    data = data + b"\x80"
    while len(data) % 64 != 56:
        data = data + b"\x00"
    return data + length.to_bytes(8, order)


def sha256(data):
    primes = first_primes(64)
    H = [fraction(p ** (1 / 2)) for p in primes[:8]]
    K = [fraction(p ** (1 / 3)) for p in primes]
    data = add_padding(data, "big")

    for start in range(0, len(data), 64):
        part = data[start:start + 64]

        W = [int.from_bytes(part[i:i + 4], "big") for i in range(0, 64, 4)]
        for i in range(16, 64):
            s0 = rotate_right(W[i - 15], 7) ^ rotate_right(W[i - 15], 18) ^ (W[i - 15] >> 3)
            s1 = rotate_right(W[i - 2], 17) ^ rotate_right(W[i - 2], 19) ^ (W[i - 2] >> 10)
            W.append((W[i - 16] + s0 + W[i - 7] + s1) % LIMIT)

        a, b, c, d, e, f, g, h = H

        for i in range(64):
            S1 = rotate_right(e, 6) ^ rotate_right(e, 11) ^ rotate_right(e, 25)
            choice = (e & f) ^ (~e & g)
            t1 = (h + S1 + choice + K[i] + W[i]) % LIMIT
            S0 = rotate_right(a, 2) ^ rotate_right(a, 13) ^ rotate_right(a, 22)
            majority = (a & b) ^ (a & c) ^ (b & c)
            t2 = (S0 + majority) % LIMIT
            a, b, c, d, e, f, g, h = (t1 + t2) % LIMIT, a, b, c, (d + t1) % LIMIT, e, f, g

        H = [(old + new) % LIMIT for old, new in zip(H, [a, b, c, d, e, f, g, h])]

    return "".join(format(x, "08x") for x in H)


def md5(data):
    shifts = [7, 12, 17, 22] * 4 + [5, 9, 14, 20] * 4 + [4, 11, 16, 23] * 4 + [6, 10, 15, 21] * 4
    K = [int(abs(math.sin(i + 1)) * LIMIT) for i in range(64)]
    state = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476]
    data = add_padding(data, "little")

    for start in range(0, len(data), 64):
        part = data[start:start + 64]
        M = [int.from_bytes(part[i:i + 4], "little") for i in range(0, 64, 4)]
        A, B, C, D = state
        for i in range(64):
            if i < 16:
                F, g = (B & C) | (~B & D), i
            elif i < 32:
                F, g = (D & B) | (~D & C), (5 * i + 1) % 16
            elif i < 48:
                F, g = B ^ C ^ D, (3 * i + 5) % 16
            else:
                F, g = C ^ (B | (~D % LIMIT)), (7 * i) % 16
            F = (F + A + K[i] + M[g]) % LIMIT
            A, B, C, D = D, (B + rotate_left(F, shifts[i])) % LIMIT, B, C
        state = [(old + new) % LIMIT for old, new in zip(state, [A, B, C, D])]

    return b"".join(x.to_bytes(4, "little") for x in state).hex()


def menu():
    while True:
        print("\n===== HASHING =====")
        print("1. Hash a text")
        print("2. Compare two texts (avalanche effect)")
        print("3. Verify a hash")
        print("4. Exit")
        option = input("Choose 1, 2, 3 or 4: ").strip()

        if option == "1":
            text = input("Enter the text: ").encode()
            print("SHA-256:", sha256(text))
            print("MD5    :", md5(text))

        elif option == "2":
            one = sha256(input("First text: ").encode())
            two = sha256(input("Second text: ").encode())
            changed = bin(int(one, 16) ^ int(two, 16)).count("1")
            print("Hash 1:", one)
            print("Hash 2:", two)
            print(f"{changed} of 256 bits changed ({changed / 256 * 100:.1f}%)")

        elif option == "3":
            text = input("Enter the text: ").encode()
            expected = input("Paste the SHA-256 hash: ").strip().lower()
            if sha256(text) == expected:
                print("MATCH: the data did not change")
            else:
                print("NO MATCH: the data is different")

        elif option == "4":
            print("Goodbye!")
            break

        else:
            print("Please choose 1, 2, 3 or 4.")


if __name__ == "__main__":
    menu()
```[cite: 1]

ملاحظة سريعة عند اللصق: في `aes.py` و`hashing.py` تأكد أن سلاسل البايتات في ملفاتك تستخدم تسلسل الهروب الفعلي (`\0` و`\x80` و`\x00`) وليس `\\0` كما يظهر داخل السلاسل النصية في الجافاسكريبت[cite: 1] — الأكواد أعلاه معدّلة بالفعل لتكون صالحة للتشغيل في بايثون.
