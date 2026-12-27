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
