from Crypto.Cipher import AES, DES
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes


def legacy(key):
    return DES.new(key, DES.MODE_CBC)  # expect: py/weak-cipher


def ecb(key):
    return AES.new(key, AES.MODE_ECB)  # expect: py/weak-cipher


def hazmat_ecb(key):
    return Cipher(algorithms.AES(key), modes.ECB())  # expect: py/weak-cipher
