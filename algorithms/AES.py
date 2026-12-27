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
