"""Encrypted socket client implementation
   Author:Naftali Bar-Giora
   Date:17/01/2025
"""

import socket
import protocol


CLIENT_RSA_P = 487
CLIENT_RSA_Q = 613

# def main():
#     self._socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
#     self._socket.connect(("127.0.0.1", protocol.PORT))

# if __name__ == "__main__":
#     main()

class Client():
    def __init__(self):
        self._socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)

    def connect(self, ip: str, port: int) -> None:
        self._socket.connect((ip, port))

    def run(self):
            
         # Diffie Hellman
            # 1 - choose private key
            private_DH_key = protocol.diffie_hellman_choose_private_key()
            # 2 - calc public key
            public_DH_key = protocol.diffie_hellman_calc_public_key(private_DH_key)
            # 3 - interact with server and calc shared secret
            self._socket.send(protocol.create_msg(str(public_DH_key)))
            server_DH_public_key = protocol.get_msg(self._socket)[1]
            shared_secret = protocol.diffie_hellman_calc_shared_secret(server_DH_public_key, private_DH_key)
        
            # RSA
            # Pick public key
            totient = (CLIENT_RSA_P - 1) * (CLIENT_RSA_Q - 1)
            public_RSA_key = protocol.get_RSA_public_key(totient)
            # Calculate matching private key
            private_RSA_key = protocol.get_RSA_private_key(totient, public_RSA_key)
        
            # Exchange RSA public key and n with server
            self._socket.send(protocol.create_msg(str(public_RSA_key)))
            self._socket.send(protocol.create_msg(str(CLIENT_RSA_P*CLIENT_RSA_Q)))
            server_public_RSA_key = protocol.get_msg(self._socket)[1]
            server_n = int(protocol.get_msg(self._socket)[1])
        
            while True:
                user_input = input("Enter command\n")
                if len(user_input) > 99:
                    print("Error: Message too long (max 99 chars)")
                    continue
                # Encrypt
                # apply symmetric encryption to the user's input
                encrypted_input = protocol.symmetric_encryption(user_input, shared_secret)
        
                # Add MAC (signature)
                # 1 - calc hash of user input
                hash = protocol.calc_hash(encrypted_input)
                # 2 - calc the MAC
                MAC = protocol.calc_MAC(hash, private_RSA_key, CLIENT_RSA_P, CLIENT_RSA_Q)
        
                # Send to server
                # Combine encrypted user's message to MAC, send to server
                MACed_msg = protocol.create_MACed_msg(encrypted_input, str(MAC))
                msg = protocol.create_msg(MACed_msg)
                self._socket.send(msg)
        
                if user_input == 'EXIT':
                    # Receive the server's response that the connection was terminated.
                    break
        
                # Receive server's message
                valid_msg, message = protocol.get_msg(self._socket)
                if not valid_msg:
                    print("Something went wrong with the length field")
        
                # Check if server's message is authentic
                # 1 - separate the message and the MAC
                message, MAC = protocol.separate_msg_MAC(message)
                # 1.5 - check if the message was intercepted
                # message = message[:-16] + "man in the midle"
                # 2 - calc hash of message
                hash = protocol.calc_hash(message)
                # 4 - use server's public RSA key to decrypt the MAC and get the hash
                decrypted_hash = protocol.hash_decryption(MAC, server_public_RSA_key, server_n)
                # 5 - check if both calculations end up with the same result
                if decrypted_hash != hash:
                    print("Server's message is not authentic")
                else:
                    # 3 - decrypt the message
                    decrypted_message = protocol.symmetric_decryption(message, shared_secret)
                    # Print server's message
                    print(decrypted_message)

            print("Closing\n")
            self._socket.close()

    def teardown(self):
        try:
            self._socket.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        self._socket.close()               