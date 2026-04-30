# SecureSocket-Crypto-Python

### **Project Overview**
This project implements a fully functional, end-to-end encrypted socket-based communication system in Python. It features a multi-layered security protocol built from scratch, ensuring data confidentiality, integrity, and authenticity. The system is designed to handle secure communication over untrusted channels using modern cryptographic principles.

### **Key Security Features**
*   **Diffie-Hellman Key Exchange:** Securely establishes a shared secret between the client and server without transmitting the key itself.
*   **Custom Symmetric Block Cipher:** An AES-like encryption algorithm utilizing Substitution-Permutation Network (SPN) architecture for message confidentiality.
*   **RSA Digital Signatures:** Ensures message authenticity by signing hashes with private keys and verifying them with public keys.
*   **Custom 16-bit Hash Function:** Produces a Message Authentication Code (MAC) for every transmission to verify data integrity.
*   **Custom Protocol Framing:** Implements a length-prefixed messaging format to handle stream-based TCP communication and prevent message fragmentation or "sticking".

### **Architecture**
The system consists of three core components:
1.  **`protocol.py`**: The cryptographic engine containing the logic for encryption, decryption, DH key exchange, RSA, and message framing.
2.  **`server.py`**: A multi-step server that listens for connections, performs the cryptographic handshake, and handles encrypted echo requests.
3.  **`client.py`**: An interactive client that initiates the secure handshake and allows users to send encrypted messages.

### **How to Run**
1.  **Install Dependencies:**
    Make sure you have `sympy` installed (you can use a virtual environment).
    ```bash
    pip install sympy
    ```
2.  **Start the Server:**
    ```bash
    python server.py
    ```
3.  **Start the Client:**
    Open a new terminal window and run:
    ```bash
    python client.py
    ```
4.  Follow the on-screen prompts in the client terminal to exchange messages securely.

### **Future Roadmap (Planned Improvements)**
*   **Multi-Client Chat:** Planning to add support for multiple concurrent clients interacting in a secure chat environment.
*   **Enhanced Hashing:** Transitioning from the current 16-bit hash to **SHA-256** to eliminate collision risks.
*   **Cipher Hardening:** Implementing multiple rounds of substitution and permutation in the symmetric cipher to align closer with full AES standards.
*   **Perfect Forward Secrecy:** Implementing ephemeral keys for every session.

### **Author's Note**
*Developed by Naftali Bar-Giora.*
*This project was developed during my study.*