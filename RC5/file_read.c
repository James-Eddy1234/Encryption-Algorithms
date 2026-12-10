#define _CRT_SECURE_NO_WARNINGS // disables compiler warning about using Windows' file functions (won't work on non-Windows machines with those functions)

#include <stdio.h> // for printf, file management
#include <stdlib.h> // for memory allocation (malloc, free)
#include <string.h> // for strlen, strcmp, memset
#include <stdint.h> // for uint

#define P 0xB7E15163u // first magic constant, made unsigned
#define Q 0x9E3779B9u // second magic constant, made unsigned

#define ROUNDS 12
#define T (2 * (ROUNDS + 1))

extern void rc5_encrypt(uint8_t *buffer, long paddedSize, const uint32_t *S); // rc5_encrypt defined in asm
extern void rc5_decrypt(uint8_t *buffer, long paddedSize, const uint32_t *S); // rc5_decrypt defined in asm


static inline uint32_t rotl32(uint32_t x, uint32_t n) {

  n &= 31;
  return (x << n) | (x >> ((32 - n) & 31));

}


void rc5_setup(const unsigned char *K, size_t b, uint32_t S[T]) {
  // w = 32, r = 12, b = ?       32 bit words (4 bytes), 12 rounds, length of key in bytes
  // u = w/8 = 4
  // c: length of key in words (1 if b = 0), word = 4 bytes
  // t = 2 * (r+1) = 26           number of round subkeys

  const int u = 4;

  const size_t c = (b == 0) ? 1 : (b + 3) / 4;
  uint32_t L[64] = {0}; // key can be at most 255 bytes, so c can be at most 64

  if (b > 255) {
    // key can be 0 - 255 bytes

    printf("Key is too long, max of 255 bytes\n");
    return;
  }

  for (int i = b-1; i != -1; i--) {
    L[i/u] = (L[i/u] << 8) + K[i];
  }
  
  S[0] = P;
  for (size_t i = 1; i < T; i++) {
    S[i] = S[i-1] + Q;
  }

  uint32_t A = 0, B = 0;
  size_t i = 0, j = 0;
  size_t count = 3 * (T > c ? T : c);

  for (size_t k = 0; k < count; k++) {

    A = S[i] = rotl32(S[i] + (A + B), 3);
    B = L[j] = rotl32(L[j] + (A + B), (A + B));

    i = (i+1) % T;
    j = (j+1) % c;

  }

}


#ifdef RC5_TEST
int main(void) {

  struct {
    uint8_t key[16];
    uint8_t pt[8];
    uint8_t ct[8];
  } tests[] = {
    {
      {0},
      {0},
      {0x21,0xA5,0xDB,0xEE,0x15,0x4B,0x8F,0x6D} },

    { {0x91,0x5F,0x46,0x19,0xBE,0x41,0xB2,0x51,0x63,0x55,0xA5,0x01,0x10,0xA9,0xCE,0x91},
      {0x21,0xA5,0xDB,0xEE,0x15,0x4B,0x8F,0x6D},
      {0xF7,0xC0,0x13,0xAC,0x5B,0x2B,0x89,0x52} },

    { {0x78,0x33,0x48,0xE7,0x5A,0xEB,0x0F,0x2F,0xD7,0xB1,0x69,0xBB,0x8D,0xC1,0x67,0x87},
      {0xF7,0xC0,0x13,0xAC,0x5B,0x2B,0x89,0x52},
      {0x2F,0x42,0xB3,0xB7,0x03,0x69,0xFC,0x92} },

    { {0xDC, 0x49, 0xDB, 0x13, 0x75, 0xA5, 0x58, 0x4F, 0x64, 0x85, 0xB4, 0x13, 0xB5, 0xF1, 0x2B, 0xAF}, 
      {0x2F, 0x42, 0xB3, 0xB7, 0x03, 0x69, 0xFC, 0x92}, 
      {0x65, 0xC1, 0x78, 0xB2, 0x84, 0xD1, 0x97, 0xCC} },

    { {0x52, 0x69, 0xF1, 0x49, 0xD4, 0x1B, 0xA0, 0x15, 0x24, 0x97, 0x57, 0x4D, 0x7F, 0x15, 0x31, 0x25}, 
      {0x65, 0xC1, 0x78, 0xB2, 0x84, 0xD1, 0x97, 0xCC}, 
      {0xEB, 0x44, 0xE4, 0x15, 0xDA, 0x31, 0x98, 0x24} },
  };

  const int numTests = (int)(sizeof(tests) / sizeof(tests[0]));
  int failures = 0;

  for (int t = 0; t < numTests; t++) {
    uint32_t S[T] = {0};
    uint8_t block[8];

    rc5_setup(tests[t].key, 16, S);

    // encrypt, plaintext should become example ciphertext
    memcpy(block, tests[t].pt, 8);
    rc5_encrypt(block, 8, S);
    int encOk = (memcmp(block, tests[t].ct, 8) == 0);

    // decrypt. ciphertext should become the plaintext
    memcpy(block, tests[t].ct, 8);
    rc5_decrypt(block, 8, S);
    int decOk = (memcmp(block, tests[t].pt, 8) == 0);

    printf("Vector %d: encrypt %s, decrypt %s\n", t + 1,
           encOk ? "PASS" : "FAIL", decOk ? "PASS" : "FAIL");

    if (!encOk || !decOk) failures++;
  }

  printf("%d of %d vectors passed.\n", numTests - failures, numTests);
}


#else


int main(int argc, char *argv[]) {

  if (argc != 5) {
    // incorrect number of arguments

    printf("Usage: %s <mode: e or d> <input file> <output file> <password>\n", argv[0]);
    return 1;
  }


  // argv[0] = program name
  char *mode = argv[1]; // e: encrypt, d: decrypt
  char *fileName = argv[2];
  char *outFileName = argv[3];
  char *password = argv[4];


  if(strcmp(fileName, outFileName) == 0) {
    // input and output file are the same

    printf("Error: input and output file must be different files.\n");
    return 1;
  }

  
  int encrypting;
  if (strcmp(mode, "e") == 0) {
    encrypting = 1; // mode: encrypt
  } else if (strcmp(mode, "d") == 0) {
    encrypting = 0; // mode: decrypt
  } else {
    // invalid input for mode
    printf("Error: mode must be 'e' to encrypt or 'd' to decrypt.\n");
    return 1;
  }


  size_t b = strlen(password);
  if (b == 0 || b > 255) {
    // password too long

    printf("Error: password must be 1 to 255 bytes.\n");
    return 1;
  }


  uint32_t S[T] = {0};
  rc5_setup((const uint8_t *)password, b, S);


  FILE *inFile = fopen(fileName, "rb"); // open file, read binary
  if (inFile == NULL) {
    // file does not exist, exit function

    printf("Error: could not open file.\n");
    return 1;
  }


  fseek(inFile, 0, SEEK_END);
  long fileSize = ftell(inFile);
  rewind(inFile);


  if (fileSize == 0) {
    // file empty, nothing to exncrypt

    printf("File is empty.\n");
    fclose(inFile);
    return 0;
  }


  if (encrypting == 0) {
    if (fileSize % 8 != 0) {
      // fileSize should be a multiple of 8 bytes if decrypting

      printf("Error: encrypted text should have a size of a multiple of 8 bytes.\n");
      fclose(inFile);
      return 1;
    }
  }


  long paddedSize;
  if (encrypting == 1) {
    paddedSize = (fileSize / 8 + 1) * 8; // total size of file must be multiple of 8 bytes
  } else {
    paddedSize = fileSize;
  }


  uint8_t *buffer = (uint8_t *)malloc(paddedSize);
  if (buffer == NULL) {
    // could not allocate memory, close file and exit function

    printf("Error: memory allocation failed.\n");
    fclose(inFile);
    return 1;
  }


  fread(buffer, 1, fileSize, inFile);
  fclose(inFile);


  uint8_t padLen = (uint8_t)(paddedSize - fileSize); // find the length of the padding needed
  memset(buffer + fileSize, padLen, padLen);


  if (encrypting == 1) {
    rc5_encrypt(buffer, paddedSize, S); // call encrypt function
  } else {
    rc5_decrypt(buffer, paddedSize, S); // call the decrypt function
  }


  // remove the padding after decryption
  size_t outSize = paddedSize;

  if (encrypting == 0) {
    uint8_t pad = buffer[paddedSize - 1];
    if (pad < 1 || pad > 8) {
      printf("Error: incorrect password or issue decrypting the file.\n");
      free(buffer);
      return 1;
    }

    for (long k = paddedSize - pad; k < paddedSize; k++) {
      if (buffer[k] != pad) {
        printf("Error: incorrect password or issue decrypting the file.\n");
        free(buffer);
        return 1;
      }
    }

    outSize = paddedSize - pad;
  }


  FILE *outFile = fopen(outFileName, "wb"); // open file, write binary
  if (outFile == NULL) {
    // could not open/create out file, free memory and exit function

    printf("Error: could not open/create output file.\n");
    free(buffer);
    return 1;
  }


  fwrite(buffer, 1, outSize, outFile);


  fclose(outFile);
  free(buffer);


  printf("File processed successfully");
  return 0;
}

#endif