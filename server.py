"""Encrypted socket server implementation
   Author:Naftali Bar-Giora
   Date: 17/01/2025
"""

import socket
import protocol
import threading
from concurrent.futures import ThreadPoolExecutor

SERVER_RSA_P = 283
SERVER_RSA_Q = 307

# def main():
#     server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
#     server_socket.bind("0.0.0.0", protocol.PORT)
#     server_socket.listen()
#     print("Server is up and running")
#     (client_socket, client_address) = server_socket.accept()
#     print("Client connected")

  

    


class Server:
    def __init__(self, max_workers: int = 10, socket_timeout: float = 30.0):
        self._socket: socket.socket
        # self.max_workers = max_workers
        self.socket_timeout = socket_timeout

        # Thread pool with max_workers concurrent execution threads
        self._executor = ThreadPoolExecutor(max_workers=max_workers)
        self._active_workers = {}
        self._lock = threading.Lock()

    def bind_and_listen(self, IP : str, port : int):
        self._socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._socket.bind((IP, port))
        self._socket.listen() 

    def accept(self):
        while True:
            try:
                client_sock, client_addr = self._socket.accept()
                
                # Protect against indefinite hangs while waiting in queue/handshake
                client_sock.settimeout(self.socket_timeout)

                worker = ServerWorker(client_sock)
                
                with self._lock:
                    self._active_workers[client_addr] = worker

                # submit() enqueues the task automatically if all max_workers are active
                future = self._executor.submit(worker.run)
                
                # Cleanup registry entry once the worker completes
                future.add_done_callback(lambda f, addr=client_addr: self._on_worker_done(addr))

            except OSError:
                break
            except KeyboardInterrupt:
                self.teardown()
                
    def _on_worker_done(self, addr: tuple):
        with self._lock:
            self._active_workers.pop(addr, None)

    def teardown(self):
        if self._socket:
            self._socket.close()

        with self._lock:
            for worker in list(self._active_workers.values()):
                worker.teardown()

        # Shutdown pool and cancel any pending queued tasks
        self._executor.shutdown(wait=True, cancel_futures=True)            
            
        
class ServerWorker:
    def __init__(self, socket: socket.socket) -> None:
        self._socket = socket
        self._stop_event = threading.Event()

    def run(self):

        # Diffie Hellman
        # 1 - choose private key
        private_DH_key = protocol.diffie_hellman_choose_private_key()
        # 2 - calc public key
        public_DH_key = protocol.diffie_hellman_calc_public_key(private_DH_key)
        # 3 - interact with client and calc shared secret
        client_DH_public_key = protocol.get_msg(self._socket)[1]
        shared_secret = protocol.diffie_hellman_calc_shared_secret(client_DH_public_key, private_DH_key)
        self._socket.send(protocol.create_msg(str(public_DH_key)))
        
        # RSA
        # Pick public key
        totient = (SERVER_RSA_P - 1) * (SERVER_RSA_Q - 1)
        public_RSA_key = protocol.get_RSA_public_key(totient)
        # Calculate matching private key
        private_RSA_key = protocol.get_RSA_private_key(totient, public_RSA_key)
        # Exchange RSA public keys with client
        client_public_RSA_key = protocol.get_msg(self._socket)[1]
        client_n = int(protocol.get_msg(self._socket)[1])
        self._socket.send(protocol.create_msg(str(public_RSA_key)))
        self._socket.send(protocol.create_msg(str(SERVER_RSA_P*SERVER_RSA_Q)))

        self._socket.settimeout(1.0)
        
        while not self._stop_event.is_set():
            # Receive client's message
            try:
                valid_msg, message = protocol.get_msg(self._socket)
                if not valid_msg:
                    if message == "EXIT":
                        break
                    print("Something went wrong with the length field")

            except socket.timeout:
                continue
            except Exception as e:
                print(f"[Thread] Error: {e}")
                break
        
            # Check if client's message is authentic
            # 1 - separate the message and the MAC
            message, MAC = protocol.separate_msg_MAC(message)
        
            # 1.5 - check if the message was intercepted
            #message = message[:-16] + "man in the middle"
        
        
            # 2 - calc hash of message
            hash = protocol.calc_hash(message)
        
            # 4 - use client's public RSA key to decrypt the MAC and get the hash
            decrypted_hash = protocol.hash_decryption(MAC, client_public_RSA_key, client_n)
        
            # 5 - check if both calculations end up with the same result
            if decrypted_hash != hash:
                print("Client's message is not authentic")
                continue

            # 3 - decrypt the message
            decrypted_message = protocol.symmetric_decryption(message, shared_secret)
        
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
            self._socket.send(msg)
        
        print("Closing\n")
        self.teardown()        

    def teardown(self):
        # Signal the run loop to stop before closing the socket
        self._stop_event.set()
        try:
            self._socket.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        self._socket.close()     