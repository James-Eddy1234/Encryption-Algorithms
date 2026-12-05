#define _CRT_SECURE_NO_WARNINGS // disables compiler warning about using Windows' file functions (won't work on non-Windows machines with those functions)

#include <stdio.h> // for printf and file management
#include <stdlib.h> // for memory allocation (malloc, free)
#include <string.h> // for strlen

extern void encrypt(char *buffer, long fileSize, char *password, int passwordLength); // encrypt function exists, written in asm


int main(int argc, char *argv[]) {

  if (argc != 3) {
    // incorrect number of arguments

    printf("Usage: %s <filename> <password>\n", argv[0]);
    return 1;
  }


  char *fileName = argv[1];
  char *password = argv[2];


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


  char *buffer = (char *)malloc(fileSize);
  if (buffer == NULL) {
    // could not allocate memory, close file and exit function

    printf("Error: memory allocation failed.\n");
    fclose(inFile);
    return 1;
  }


  fread(buffer, 1, fileSize, inFile);
  fclose(inFile);


  int passwordLength = strlen(password);
  if (passwordLength == 0) {
    // empty password, can't be used

    printf("Error: Password can not be empty.\n");
    free(buffer);
    return 1;
  }

  
  encrypt(buffer, fileSize, password, passwordLength);


  FILE *outFile = fopen(fileName, "wb"); // open file, write binary
  if (outFile == NULL) {
    // could not open/create out file, free memory and exit function

    printf("Error: could not open/create output file.\n");
    free(buffer);
    return 1;
  }


  fwrite(buffer, 1, fileSize, outFile);


  fclose(outFile);
  free(buffer);


  printf("File processed successfully");
  return 0;
}