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
