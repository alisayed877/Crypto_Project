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
