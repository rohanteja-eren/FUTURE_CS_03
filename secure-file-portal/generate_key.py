# generate_key.py
import os  # <-- ADD THIS LINE
from Crypto.Random import get_random_bytes

KEY_DIR = 'keys' # Define the directory name
KEY_FILE = os.path.join(KEY_DIR, 'secret.key') # Create the full path

# Create the keys directory if it doesn't exist
os.makedirs(KEY_DIR, exist_ok=True) # <-- ADD THIS LINE

# Generate a 256-bit (32-byte) key for AES-256
key = get_random_bytes(32)

# Save the key to a file in the 'keys' directory
with open(KEY_FILE, 'wb') as key_file: # <-- USE THE FULL PATH VARIABLE
    key_file.write(key)

print(f"Secret key generated and saved to {KEY_FILE}")