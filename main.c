#include "aes.h"
#include <ctype.h>

// Function prototypes
void print_menu();
void encrypt_text();
void decrypt_text();
void encrypt_from_file();
void decrypt_from_file();
void get_key_from_user(uint8_t *key);

int main() {
    int choice;
    
    printf("========================================\n");
    printf("    AES-128 Encryption/Decryption Tool   \n");
    printf("========================================\n");
    
    while (1) {
        print_menu();
        printf("Enter your choice (1-5): ");
        scanf("%d", &choice);
        getchar();  // Consume newline
        
        switch (choice) {
            case 1:
                encrypt_text();
                break;
            case 2:
                decrypt_text();
                break;
            case 3:
                encrypt_from_file();
                break;
            case 4:
                decrypt_from_file();
                break;
            case 5:
                printf("Exiting... Goodbye!\n");
                return 0;
            default:
                printf("Invalid choice! Please try again.\n");
        }
        
        printf("\nPress Enter to continue...");
        getchar();
    }
    
    return 0;
}

void print_menu() {
    printf("\n========== MAIN MENU ==========\n");
    printf("1. Encrypt Text\n");
    printf("2. Decrypt Text\n");
    printf("3. Encrypt File\n");
    printf("4. Decrypt File\n");
    printf("5. Exit\n");
    printf("===============================\n");
}

void encrypt_text() {
    char plaintext[1024];
    char key_str[33];
    uint8_t key[AES_KEY_SIZE];
    uint8_t input[AES_BLOCK_SIZE];
    uint8_t encrypted[AES_BLOCK_SIZE];
    char hex_output[AES_BLOCK_SIZE * 2 + 1];
    
    printf("\n=== TEXT ENCRYPTION ===\n");
    
    // Get plaintext
    printf("Enter plaintext (max 1023 chars): ");
    fgets(plaintext, sizeof(plaintext), stdin);
    plaintext[strcspn(plaintext, "\n")] = '\0';  // Remove newline
    
    size_t text_len = strlen(plaintext);
    
    // Get key
    get_key_from_user(key);
    
    printf("\nEncrypting...\n");
    
    // Process each block
    size_t blocks = (text_len + AES_BLOCK_SIZE - 1) / AES_BLOCK_SIZE;
    size_t padded_len = blocks * AES_BLOCK_SIZE;
    
    // Create padded buffer
    uint8_t *padded_text = malloc(padded_len);
    memcpy(padded_text, plaintext, text_len);
    pkcs7_pad(padded_text, &padded_len, AES_BLOCK_SIZE);
    
    printf("\nEncrypted Result (Hex):\n");
    
    // Encrypt each block
    for (size_t i = 0; i < blocks; i++) {
        aes_encrypt(padded_text + i * AES_BLOCK_SIZE, key, encrypted);
        bytes_to_hex(encrypted, AES_BLOCK_SIZE, hex_output);
        printf("%s", hex_output);
    }
    printf("\n");
    
    free(padded_text);
}

void decrypt_text() {
    char ciphertext_hex[2049];
    char key_str[33];
    uint8_t key[AES_KEY_SIZE];
    uint8_t encrypted[AES_BLOCK_SIZE];
    uint8_t decrypted[AES_BLOCK_SIZE];
    
    printf("\n=== TEXT DECRYPTION ===\n");
    
    // Get ciphertext
    printf("Enter ciphertext in hex format (max 2048 chars): ");
    fgets(ciphertext_hex, sizeof(ciphertext_hex), stdin);
    ciphertext_hex[strcspn(ciphertext_hex, "\n")] = '\0';
    
    // Validate hex input
    size_t hex_len = strlen(ciphertext_hex);
    if (hex_len % 32 != 0) {  // Each block is 32 hex chars (16 bytes)
        printf("Error: Invalid ciphertext length! Must be multiple of 32 hex characters.\n");
        return;
    }
    
    // Get key
    get_key_from_user(key);
    
    printf("\nDecrypting...\n");
    
    size_t blocks = hex_len / 32;
    uint8_t *combined_output = malloc(blocks * AES_BLOCK_SIZE + 1);
    size_t total_len = 0;
    
    // Decrypt each block
    for (size_t i = 0; i < blocks; i++) {
        char block_hex[33];
        memcpy(block_hex, ciphertext_hex + i * 32, 32);
        block_hex[32] = '\0';
        
        hex_to_bytes(block_hex, encrypted, AES_BLOCK_SIZE);
        aes_decrypt(encrypted, key, decrypted);
        
        memcpy(combined_output + i * AES_BLOCK_SIZE, decrypted, AES_BLOCK_SIZE);
        total_len += AES_BLOCK_SIZE;
    }
    
    // Remove padding
    pkcs7_unpad(combined_output, &total_len, AES_BLOCK_SIZE);
    combined_output[total_len] = '\0';
    
    printf("\nDecrypted Text:\n%s\n", combined_output);
    
    free(combined_output);
}

void encrypt_from_file() {
    char input_filename[256];
    char output_filename[256];
    char key_str[33];
    uint8_t key[AES_KEY_SIZE];
    
    printf("\n=== FILE ENCRYPTION ===\n");
    
    // Get filenames
    printf("Enter input filename: ");
    fgets(input_filename, sizeof(input_filename), stdin);
    input_filename[strcspn(input_filename, "\n")] = '\0';
    
    printf("Enter output filename: ");
    fgets(output_filename, sizeof(output_filename), stdin);
    output_filename[strcspn(output_filename, "\n")] = '\0';
    
    // Get key
    get_key_from_user(key);
    
    printf("\nEncrypting file...\n");
    
    // Open files
    FILE *input_file = fopen(input_filename, "rb");
    if (!input_file) {
        printf("Error: Cannot open input file!\n");
        return;
    }
    
    FILE *output_file = fopen(output_filename, "wb");
    if (!output_file) {
        printf("Error: Cannot create output file!\n");
        fclose(input_file);
        return;
    }
    
    // Get file size
    fseek(input_file, 0, SEEK_END);
    long file_size = ftell(input_file);
    fseek(input_file, 0, SEEK_SET);
    
    // Read file content
    uint8_t *file_data = malloc(file_size);
    fread(file_data, 1, file_size, input_file);
    
    // Pad data
    size_t padded_size = file_size;
    pkcs7_pad(file_data, &padded_size, AES_BLOCK_SIZE);
    
    // Encrypt block by block
    uint8_t encrypted[AES_BLOCK_SIZE];
    for (size_t i = 0; i < padded_size; i += AES_BLOCK_SIZE) {
        aes_encrypt(file_data + i, key, encrypted);
        fwrite(encrypted, 1, AES_BLOCK_SIZE, output_file);
    }
    
    printf("File encrypted successfully!\n");
    printf("Original size: %ld bytes\n", file_size);
    // printf("Encrypted size: %ld bytes\n", padded_size);
    
    // Cleanup
    free(file_data);
    fclose(input_file);
    fclose(output_file);
}

void decrypt_from_file() {
    char input_filename[256];
    char output_filename[256];
    char key_str[33];
    uint8_t key[AES_KEY_SIZE];
    
    printf("\n=== FILE DECRYPTION ===\n");
    
    // Get filenames
    printf("Enter input filename: ");
    fgets(input_filename, sizeof(input_filename), stdin);
    input_filename[strcspn(input_filename, "\n")] = '\0';
    
    printf("Enter output filename: ");
    fgets(output_filename, sizeof(output_filename), stdin);
    output_filename[strcspn(output_filename, "\n")] = '\0';
    
    // Get key
    get_key_from_user(key);
    
    printf("\nDecrypting file...\n");
    
    // Open files
    FILE *input_file = fopen(input_filename, "rb");
    if (!input_file) {
        printf("Error: Cannot open input file!\n");
        return;
    }
    
    FILE *output_file = fopen(output_filename, "wb");
    if (!output_file) {
        printf("Error: Cannot create output file!\n");
        fclose(input_file);
        return;
    }
    
    // Get file size
    fseek(input_file, 0, SEEK_END);
    long file_size = ftell(input_file);
    fseek(input_file, 0, SEEK_SET);
    
    if (file_size % AES_BLOCK_SIZE != 0) {
        printf("Error: Invalid encrypted file size!\n");
        fclose(input_file);
        fclose(output_file);
        return;
    }
    
    // Decrypt block by block
    uint8_t encrypted[AES_BLOCK_SIZE];
    uint8_t decrypted[AES_BLOCK_SIZE];
    uint8_t *all_decrypted = malloc(file_size);
    size_t total_decrypted = 0;
    
    for (size_t i = 0; i < file_size; i += AES_BLOCK_SIZE) {
        fread(encrypted, 1, AES_BLOCK_SIZE, input_file);
        aes_decrypt(encrypted, key, decrypted);
        memcpy(all_decrypted + i, decrypted, AES_BLOCK_SIZE);
        total_decrypted += AES_BLOCK_SIZE;
    }
    
    // Remove padding
    pkcs7_unpad(all_decrypted, &total_decrypted, AES_BLOCK_SIZE);
    
    // Write to output file
    fwrite(all_decrypted, 1, total_decrypted, output_file);
    
    printf("File decrypted successfully!\n");
    printf("Encrypted size: %ld bytes\n", file_size);
    // printf("Decrypted size: %ld bytes\n", total_decrypted);
    
    // Cleanup
    free(all_decrypted);
    fclose(input_file);
    fclose(output_file);
}

void get_key_from_user(uint8_t *key) {
    char key_str[33];
    int valid_key = 0;
    
    while (!valid_key) {
        printf("Enter 16-byte key (32 hex characters): ");
        fgets(key_str, sizeof(key_str), stdin);
        key_str[strcspn(key_str, "\n")] = '\0';
        
        if (strlen(key_str) != 32) {
            printf("Error: Key must be exactly 32 hex characters!\n");
            continue;
        }
        
        // Validate hex characters
        valid_key = 1;
        for (int i = 0; i < 32; i++) {
            if (!isxdigit(key_str[i])) {
                printf("Error: Key contains invalid hex characters!\n");
                valid_key = 0;
                break;
            }
        }
        
        if (valid_key) {
            hex_to_bytes(key_str, key, AES_KEY_SIZE);
        }
    }
}