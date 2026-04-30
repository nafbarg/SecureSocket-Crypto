"""Encrypted socket server implementation
   Author:Naftali Bar-Giora
   Date: 17/01/2025
"""

import socket
import protocol

SERVER_RSA_P = 283
SERVER_RSA_Q = 307

def main():
    server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server_socket.bind(("0.0.0.0", protocol.PORT))
    server_socket.listen()
    print("Server is up and running")
    (client_socket, client_address) = server_socket.accept()
    print("Client connected")

    # Diffie Hellman
    # 1 - choose private key
    private_DH_key = protocol.diffie_hellman_choose_private_key()
    # 2 - calc public key
    public_DH_key = protocol.diffie_hellman_calc_public_key(private_DH_key)
    # 3 - interact with client and calc shared secret
    client_DH_public_key = protocol.get_msg(client_socket)[1]
    shared_secret = protocol.diffie_hellman_calc_shared_secret(client_DH_public_key, private_DH_key)
    client_socket.send(protocol.create_msg(str(public_DH_key)))

    # RSA
    # Pick public key
    totient = (SERVER_RSA_P - 1) * (SERVER_RSA_Q - 1)
    public_RSA_key = protocol.get_RSA_public_key(totient)
    # Calculate matching private key
    private_RSA_key = protocol.get_RSA_private_key(totient, public_RSA_key)
    # Exchange RSA public keys with client
    client_public_RSA_key = protocol.get_msg(client_socket)[1]
    client_n = int(protocol.get_msg(client_socket)[1])
    client_socket.send(protocol.create_msg(str(public_RSA_key)))
    client_socket.send(protocol.create_msg(str(SERVER_RSA_P*SERVER_RSA_Q)))


    while True:
        # Receive client's message
        valid_msg, message = protocol.get_msg(client_socket)
        if not valid_msg:
            if message == "EXIT":
                break
            print("Something went wrong with the length field")

        # Check if client's message is authentic
        # 1 - separate the message and the MAC
        message, MAC = protocol.separate_msg_MAC(message)

        # 1.5 - check if the message was intercepted
        #message = message[:-16] + "man in the midle"


        # 2 - calc hash of message
        hash = protocol.calc_hash(message)

        # 3 - decrypt the message
        decrypted_message = protocol.symmetric_decryption(message, shared_secret)

        # 4 - use client's public RSA key to decrypt the MAC and get the hash
        decrypted_hash = protocol.hash_decryption(MAC, client_public_RSA_key, client_n)

        # 5 - check if both calculations end up with the same result
        if decrypted_hash != hash:
            print("Client's message is not authentic")
            continue

        # Create response. The response would be the echo of the client's message
        encrypted_response = protocol.symmetric_encryption(decrypted_message, shared_secret)
        hash = protocol.calc_hash(encrypted_response)
        MAC = protocol.calc_MAC(hash, private_RSA_key, SERVER_RSA_P, SERVER_RSA_Q)
        MACed_msg = protocol.create_MACed_msg(encrypted_response, str(MAC))
        # Encrypt
        # apply symmetric encryption to the server's message

        # Send to client
        # Combine encrypted user's message to MAC, send to client
        msg = protocol.create_msg(MACed_msg)
        client_socket.send(msg)

    print("Closing\n")
    client_socket.close()
    server_socket.close()


if __name__ == "__main__":
    main()
