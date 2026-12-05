from Crypto.Cipher import AES
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes


def gcm(key):
    return AES.new(key, AES.MODE_GCM)


def hazmat_gcm(key, iv):
    return Cipher(algorithms.AES(key), modes.GCM(iv))
