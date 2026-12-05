; Input 1: size of buffer
; Input 2: length of password

; Registers:
; al: low 8 bits of rax, all the space needed for its use here
; bl: low 8 bits of rbx, all the space needed for its use here
; rcx: buffer pointer
; rdx: fileSize
; r8: password pointer
; r9: passwordLength
; r10: file index counter
; r11: password index counter


section .text
global encrypt

encrypt: ; entry point from C function call

  push rbx ; saving before use
  mov r10, 0 ; zero out counter before use
  mov r11, 0 ; zero out counter before use


loop:

  cmp r10, rdx ; compare file index to fileSize
  je done ; finished encrypting

  mov al, byte[rcx + r10]; get current byte from buffer at file index
  mov bl, byte[r8 + r11]; get current byte from password at password index

  xor al, bl ; xor byte from buffer with byte from password, store in al
  mov byte[rcx + r10], al ; write encrypted byte back into buffer

  add r11, 1 ; increment password index
  cmp r11, r9 ; check if password index has reached passwordLength
  jne skip_password_index_reset
  mov r11, 0 ; reset password index otherwise


skip_password_index_reset:

  add r10, 1 ; increment file index
  jmp loop


done:

  pop rbx
  ret