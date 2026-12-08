import numpy as np
from PIL import Image
import time
import os


DELIMITER = "<<<END>>>"

def clean_path(path):
    """Removes extra quotes when dragging and dropping files into the terminal."""
    return path.strip().strip('"').strip("'")

def encode_image(image_path, secret_message, output_path):
    start_time = time.time()
    
    if not os.path.exists(image_path):
        print(f"[-] Error: File '{image_path}' not found.")
        return


    img = Image.open(image_path).convert('RGB')
    img_array = np.array(img, dtype=np.uint8)
    

    full_message = secret_message + DELIMITER
    binary_message = ''.join(format(ord(char), '08b') for char in full_message)
    msg_len = len(binary_message)
    

    flat_img = img_array.flatten()
    
    if msg_len > len(flat_img):
        raise ValueError("Error: Message is too large for this image! Use a higher-resolution image.")
    

    msg_bits = np.array([int(bit) for bit in binary_message], dtype=np.uint8)
    

    flat_img[:msg_len] = (flat_img[:msg_len] & 254) | msg_bits
    

    encoded_img_array = flat_img.reshape(img_array.shape)
    encoded_img = Image.fromarray(encoded_img_array)
    encoded_img.save(output_path, format="PNG")
    
    elapsed = (time.time() - start_time) * 1000
    print(f"\n[+] Success! Secret message hidden in '{output_path}' ({elapsed:.2f} ms)")

def decode_image(image_path):
    start_time = time.time()
    
    if not os.path.exists(image_path):
        print(f"[-] Error: File '{image_path}' not found.")
        return None

    img = Image.open(image_path).convert('RGB')
    flat_img = np.array(img, dtype=np.uint8).flatten()
    

    lsb_bits = flat_img & 1
    
  
    bytes_array = np.packbits(lsb_bits)
    
    chars = []
    delimiter_len = len(DELIMITER)
    
    for byte in bytes_array:
        chars.append(chr(byte))

        if len(chars) >= delimiter_len and ''.join(chars[-delimiter_len:]) == DELIMITER:
            secret_message = ''.join(chars[:-delimiter_len])
            elapsed = (time.time() - start_time) * 1000
            print(f"\n[+] Hidden Message Found ({elapsed:.2f} ms):\n{secret_message}")
            return secret_message
            
    print("\n[-] No hidden message found in this image.")
    return None

if __name__ == "__main__":
    print("=== GHOSTPIXEL: FAST STEGANOGRAPHY TOOL ===")
    print("1. Encode (Hide a message inside an image)")
    print("2. Decode (Extract a message from an image)")
    
    choice = input("\nSelect an option (1 or 2): ").strip()
    
    if choice == '1':
        in_img = clean_path(input("Enter original image path (or drag & drop file): "))
        msg = input("Enter secret message to hide: ")
        out_img = clean_path(input("Enter output image name (must end with .png, e.g., horse.png): "))
        
   
        if not out_img.lower().endswith('.png'):
            out_img += '.png'
            
        encode_image(in_img, msg, out_img)
        
    elif choice == '2':
        sec_img = clean_path(input("Enter secret image path (or drag & drop file): "))
        decode_image(sec_img)
    else:
        print("[-] Invalid option! Please enter 1 or 2.")