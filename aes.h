#ifndef AES_H
#define AES_H

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

// AES Constants
#define AES_BLOCK_SIZE 16      // 128 bits = 16 bytes
#define AES_KEY_SIZE 16        // 128 bits = 16 bytes
#define AES_ROUNDS 10          // 10 rounds for AES-128
#define AES_STATE_SIZE 4       // 4x4 state matrix

// Function prototypes
void aes_encrypt(const uint8_t *input, const uint8_t *key, uint8_t *output);
void aes_decrypt(const uint8_t *input, const uint8_t *key, uint8_t *output);
void aes_encrypt_file(const char *input_file, const char *output_file, const uint8_t *key);
void aes_decrypt_file(const char *input_file, const char *output_file, const uint8_t *key);
void bytes_to_hex(const uint8_t *bytes, size_t len, char *hex);
void hex_to_bytes(const char *hex, uint8_t *bytes, size_t len);
void pkcs7_pad(uint8_t *data, size_t *len, size_t block_size);
void pkcs7_unpad(uint8_t *data, size_t *len, size_t block_size);

#endif