# app.py
import os
from flask import Flask, request, redirect, url_for, send_from_directory, render_template_string
from werkzeug.utils import secure_filename
from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes
from Crypto.Util.Padding import pad, unpad

# --- CONFIGURATION ---
# Use absolute paths for reliability
BASE_DIR = os.path.abspath(os.path.dirname(__file__))
TEMP_UPLOAD_FOLDER = os.path.join(BASE_DIR, 'temp_uploads')
ENCRYPTED_FOLDER = os.path.join(BASE_DIR, 'encrypted_files')
KEY_FILE = os.path.join(BASE_DIR, 'keys/secret.key')
CHUNK_SIZE = 64 * 1024 # 64KB chunks for reading/writing files

app = Flask(__name__)
app.config['TEMP_UPLOAD_FOLDER'] = TEMP_UPLOAD_FOLDER
app.config['ENCRYPTED_FOLDER'] = ENCRYPTED_FOLDER

# --- HELPER FUNCTIONS ---

def load_key():
    """Loads the secret key from the key file."""
    with open(KEY_FILE, 'rb') as f:
        return f.read()

def encrypt_file(key, in_filepath, out_filepath):
    """Encrypts a file using AES-GCM."""
    # GCM is an authenticated encryption mode. It provides both confidentiality and integrity.
    nonce = get_random_bytes(16) # Nonce should be unique for each encryption with the same key
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    
    with open(in_filepath, 'rb') as infile, open(out_filepath, 'wb') as outfile:
        # Store nonce at the beginning of the file. It's not secret.
        outfile.write(nonce)
        
        while True:
            chunk = infile.read(CHUNK_SIZE)
            if len(chunk) == 0:
                break
            outfile.write(cipher.encrypt(chunk))
            
    # The tag is used to verify the integrity of the data on decryption
    tag = cipher.digest()
    with open(out_filepath, 'ab') as outfile: # Append the tag to the end of the file
        outfile.write(tag)

# PASTE THIS NEW, CORRECTED FUNCTION
def decrypt_file(key, in_filepath, out_filepath):
    """Decrypts a file using AES-GCM (Improved Version)."""
    file_size = os.path.getsize(in_filepath)
    # An encrypted file must contain at least the nonce (16) and tag (16).
    if file_size < 32:
        raise ValueError("Invalid encrypted file: too short to be valid.")

    with open(in_filepath, 'rb') as f:
        # Read the nonce from the beginning
        nonce = f.read(16)
        
        # Read the tag from the end
        f.seek(-16, os.SEEK_END)
        tag = f.read(16)
        
        # Read the ciphertext (everything between nonce and tag)
        f.seek(16)
        ciphertext = f.read(file_size - 32)
        
        cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
        
        try:
            # Decrypt and verify in one step
            decrypted_data = cipher.decrypt_and_verify(ciphertext, tag)
        except ValueError:
            # If verification fails, do not write the potentially tampered output file.
            raise ValueError("Decryption failed: Authentication tag is incorrect. The file may be corrupt or tampered with.")

        with open(out_filepath, 'wb') as f_out:
            f_out.write(decrypted_data)
        
        print("File decrypted and verified successfully.")


# --- FLASK ROUTES ---

@app.route('/')
def index():
    """Main page with upload form and list of encrypted files."""
    files = os.listdir(app.config['ENCRYPTED_FOLDER'])
    return render_template_string('''
    <!doctype html>
    <title>Secure File Portal</title>
    <h1>Upload New File</h1>
    <form method=post enctype=multipart/form-data action="{{ url_for('upload_file') }}">
      <input type=file name=file>
      <input type=submit value=Upload>
    </form>
    <hr>
    <h1>Encrypted Files</h1>
    <ul>
    {% for file in files %}
      <li>{{ file }} <a href="{{ url_for('download_file', filename=file) }}">Download</a></li>
    {% endfor %}
    </ul>
    ''', files=files)

@app.route('/upload', methods=['POST'])
def upload_file():
    """Handles file upload, encryption, and storage."""
    if 'file' not in request.files:
        return 'No file part', 400
    file = request.files['file']
    if file.filename == '':
        return 'No selected file', 400
    
    if file:
        filename = secure_filename(file.filename)
        temp_path = os.path.join(app.config['TEMP_UPLOAD_FOLDER'], filename)
        encrypted_path = os.path.join(app.config['ENCRYPTED_FOLDER'], filename + '.enc')
        
        # 1. Save the original file temporarily
        file.save(temp_path)
        
        # 2. Encrypt the file
        key = load_key()
        encrypt_file(key, temp_path, encrypted_path)
        
        # 3. Securely delete the original temporary file
        os.remove(temp_path)
        
        return redirect(url_for('index'))

@app.route('/download/<filename>')
def download_file(filename):
    """Handles decryption and sends the file to the user."""
    encrypted_path = os.path.join(app.config['ENCRYPTED_FOLDER'], filename)
    decrypted_path = os.path.join(app.config['TEMP_UPLOAD_FOLDER'], filename.replace('.enc', ''))

    # Check if the encrypted file exists
    if not os.path.exists(encrypted_path):
        return "File not found.", 404
        
    try:
        # 1. Decrypt the file to a temporary location
        key = load_key()
        decrypt_file(key, encrypted_path, decrypted_path)
        
        # 2. Send the decrypted file to the user for download
        # as_attachment=True forces the browser to download the file
        response = send_from_directory(
            directory=app.config['TEMP_UPLOAD_FOLDER'],
            path=filename.replace('.enc', ''),
            as_attachment=True
        )
        
        # 3. Use a callback to delete the temporary decrypted file after the response is sent
        @response.call_on_close
        def cleanup():
            os.remove(decrypted_path)

        return response
        
    except ValueError as e:
        # This catches the authentication error from decrypt_file
        return str(e), 500
    except Exception as e:
        return f"An error occurred: {e}", 500

if __name__ == '__main__':
    app.run(debug=True, port=5000)