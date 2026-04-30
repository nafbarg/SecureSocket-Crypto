"""Encrypted sockets implementation
   Author: Naftali Bar-Giora
   Date:17/01/2025
"""

import random
from sympy import isprime
from sympy import mod_inverse

LENGTH_FIELD_SIZE = 2
PORT = 8820

DIFFIE_HELLMAN_P = 53
DIFFIE_HELLMAN_G = 71

# Generate a random permutation of numbers 0–255
def generate_lookup_table(seed=42):
    random.seed(seed)  # Set seed for reproducibility
    table = list(range(256))
    random.shuffle(table)
    return table

def symmetric_encryption(input_data, key):
    """
    Perform block encryption with a 16-bit key.
    Each block consists of 4 bytes (32 bits).
    """
    # Step 1: Pad the input data with zeros to ensure it is a multiple of 4 bytes
    while len(input_data) % 4 != 0:
        input_data += '\x00'

    # Split the input data into blocks of 4 bytes each
    blocks = [input_data[i:i+4] for i in range(0, len(input_data), 4)]

    # Define a lookup table (used for substitution in the encryption process)
    lookup_table = generate_lookup_table()

    # Function to apply the lookup table on a byte
    def apply_lookup(byte_value):
        return lookup_table[byte_value]

    # Function to encrypt a single block
    def encrypt_block(block):
        # Convert each character in the block to its numeric value (byte)
        block_bytes = [ord(char) for char in block]

        # Step A: Perform XOR between every two bytes and the encryption key
        block_bytes = [block_bytes[i] ^ ((key >> (8 * (1 - i % 2))) & 0xFF) for i in range(4)]

        # Step B: Apply substitution using the lookup table
        block_bytes = [apply_lookup(byte) for byte in block_bytes]

        # Step C: Rotate the order of the bytes circularly
        block_bytes = [block_bytes[1], block_bytes[2], block_bytes[3], block_bytes[0]]

        # Step D: Perform XOR again between every two bytes and the encryption key
        block_bytes = [block_bytes[i] ^ ((key >> (8 * (1 - i % 2))) & 0xFF) for i in range(4)]

        # Convert the block bytes back into characters
        return ''.join(chr(byte) for byte in block_bytes)

    # Encrypt each block and collect the results
    encrypted_blocks = [encrypt_block(block) for block in blocks]

    # Concatenate all encrypted blocks into a single string
    encrypted_data = ''.join(encrypted_blocks)

    return encrypted_data

def symmetric_decryption(input_data, key):
    """
    Perform block decryption with a 16-bit key.
    Each block consists of 4 bytes (32 bits).
    """
    # Define the lookup table (reverse of the encryption table)
    lookup_table = generate_lookup_table()  # Assuming the table generation function exists
    reverse_table = [0] * 256
    for i, val in enumerate(lookup_table):
        reverse_table[val] = i

    # Split the input data into blocks of 4 bytes each
    blocks = [input_data[i:i+4] for i in range(0, len(input_data), 4)]

    # Function to decrypt a single block
    def decrypt_block(block):
        # Convert each character in the block to its numeric value (byte)
        block_bytes = [ord(char) for char in block]

        # Step D: Perform XOR between every two bytes and the encryption key
        block_bytes = [block_bytes[i] ^ ((key >> (8 * (1 - i % 2))) & 0xFF) for i in range(4)]

        # Step C: Reverse the circular byte rotation
        block_bytes = [block_bytes[3], block_bytes[0], block_bytes[1], block_bytes[2]]

        # Step B: Reverse substitution using the reverse lookup table
        block_bytes = [reverse_table[byte] for byte in block_bytes]

        # Step A: Perform XOR again between every two bytes and the encryption key
        block_bytes = [block_bytes[i] ^ ((key >> (8 * (1 - i % 2))) & 0xFF) for i in range(4)]

        # Convert the block bytes back into characters
        return ''.join(chr(byte) for byte in block_bytes)

    # Decrypt each block and collect the results
    decrypted_blocks = [decrypt_block(block) for block in blocks]

    # Concatenate all decrypted blocks into a single string
    decrypted_data = ''.join(decrypted_blocks)

    # Remove padding (trailing zeros added during encryption)
    decrypted_data = decrypted_data.rstrip('\x00')

    return decrypted_data


def diffie_hellman_choose_private_key():
    """Choose a 16 bit size private key """
    private_key = random.randint(0, 2**16)
    return private_key

def diffie_hellman_calc_public_key(private_key):
    """G**private_key mod P"""
    public_key = (DIFFIE_HELLMAN_G ** private_key) % DIFFIE_HELLMAN_P
    return public_key

def diffie_hellman_calc_shared_secret(other_side_public, my_private):
    """other_side_public**my_private mod P"""
    shared_secret = (int(other_side_public) ** my_private) % DIFFIE_HELLMAN_P
    return shared_secret


def get_RSA_public_key(totient):
    """Select a public key for RSA
    The key must be prime
    The key must be smaller than the totient
    The totient must not be divisible by the key"""
    while True:
        public_key = random.randint(2, totient - 1)
        if isprime(public_key) and totient % public_key != 0:
            return public_key

def get_RSA_private_key(totient, public_key):
    """Calculate the RSA private key.
    Use the condition: Private*Public mod Totient == 1
    Totient = (p-1)(q-1)"""

    # Iterate through possible values of d to find the private key
    for d in range(1, totient):
        if (public_key * d) % totient == 1:
            return d

    raise ValueError("No valid private key found.")


def calc_hash(message):
    """Create some sort of hash from the message
    Result must have a fixed size of 16 bits"""
    hash_value = 0
    for char in message:
        hash_value = (hash_value * 31 + ord(char)) & 0xFFFF  # Keep it 16-bit
    return hash_value

def calc_MAC(hash, RSA_private_key, p, q):
    """Calculate the signature, using RSA alogorithm
    hash**RSA_private_key mod (P*Q)"""
    signature = pow(hash, RSA_private_key, p * q)
    return signature

def hash_decryption(MAC, RSA_public_key, n):
    """Decrypt the hash using the RSA public key
    MAC**RSA_public_key mod n"""
    decrypted_hash = pow(int(MAC), int(RSA_public_key), n)
    return decrypted_hash


def create_MACed_msg(message, MAC):
    """Combine the message and the MAC with the length of the MAC as the first two bytes"""
    mac_length = len(MAC)
    length_field = str(mac_length).zfill(2)
    return length_field + MAC + message

def separate_msg_MAC(message):
    """Separate the message and the MAC
    The first two bytes of the message represent the length of the MAC"""
    mac_length = int(message[:2])
    MAC = message[2:2 + mac_length]
    message = message[2 + mac_length:]
    return message, MAC

def create_msg(data):
    """Create a valid protocol message, with length field
    For example, if data = "hello world",
    then "11hello world" should be returned"""
    length = str(len(data))
    length_field_value = length.zfill(LENGTH_FIELD_SIZE)
    message = length_field_value + data
    return message.encode('latin-1')

def get_msg(my_socket):
    """Extract message from protocol, without the length field
       If length field does not include a number, returns False, "Error" """
    try:
        length_field = my_socket.recv(LENGTH_FIELD_SIZE).decode('latin-1')
        if not length_field.isdigit():
            return False, "Error"
        length = int(length_field)

        message = my_socket.recv(length).decode('latin-1')
        return True, message


    except ConnectionAbortedError as e:
        print(f"Connection aborted: {e}")
        return False, "EXIT"
    except Exception as e:
        print(f"Error receiving message: {e}")
        return False, "EXIT"