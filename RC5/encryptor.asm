; Input 1: buffer pointer
; Input 2: paddedSize
; Input 3: expanded key pointer

; Registers: 
;
; rcx: buffer pointer (input 1)
; rdx: paddedSize (input 2)
; r8: expanded key pointer (input 3)
 
; r9: index counter for current location in buffer
; eax: buffer at r9, 32 bit half of rax
; ebx: buffer at r9 + 4, 32 bit half of rbx

; r10: round counter


section .text
global rc5_encrypt
rc5_encrypt: ; entry point for encryption function

  push rbx ; important register, need to push before use
  mov r11, rcx ; save copy of buffer pointer, need cl for rol
  movsxd rdx, edx ; paddedSize goes to edx because it is 32 bits, no guarantee higher bits were zeroed out
  mov r9, 0 ; zero out counter before use

  .outer_loop: ; iterates through buffer

    mov eax, dword[r11 + r9] ; move buffer[r9] into rax
    mov ebx, dword[r11 + r9 + 4] ; move buffer[r9 + 4] into rbx (+4 bc each 8 byte block holds two 4 byte words)

    add eax, dword[r8] ; add S[0] to rax (MODULAR ADDITION step in encryption, step 1)
    add ebx, dword[r8 + 4] ; add S[1] to rbx (MODULAR ADDITION step in encryption, step 1)

    mov r10, 1 ; reset round counter before using again
    .inner_loop: ; iterates through the number of rounds
      
      ; A = ((A ^ B) <<< B) + S[2i], first half of round
      xor eax, ebx ; A xor B (ENCRYPTION STEP)
      mov ecx, ebx ; need value to rotate by B
      rol eax, cl ; rotate (ENCRYPTION STEP)
      add eax, dword[r8 + r10 * 8] ; need to move by 8 bytes each time (4 byte words), modular addition (ENCRYPTION STEP)

      ; B = ((B ^ A) <<< A) + S[2i + 1], second half of round
      xor ebx, eax ; B xor A (ENCRYPTION STEP)
      mov ecx, eax ; need value to roate by A
      rol ebx, cl ; rotate (ENCRYPTION STEP)
      add ebx, dword[r8 + r10 * 8 + 4] ; modular addition (ENCRYPTION STEP)

      
      add r10, 1 ; increment round counter
      cmp r10, 12 ; 12 rounds
      jle .inner_loop ; run inner loop for 12 rounds

    mov dword[r11 + r9], eax ; write eax back to buffer, replacing unencrypted data
    mov dword[r11 + r9 + 4], ebx ; write ebx back to buffer, replacing unencrypted data

    add r9, 8 ; increment buffer index counter by 8
    cmp r9, rdx ; compare buffer index counter to paddedSize, stop if equal
    jl .outer_loop ; not finished, run loop again

  pop rbx
  ret

global rc5_decrypt
rc5_decrypt: ; entry point for decryption function

  push rbx ; important register, need to push before use
  mov r11, rcx ; save copy of buffer pointer, need cl for rol
  movsxd rdx, edx ; paddedSize goes to edx because it is 32 bits, no guarantee higher bits were zeroed out
  mov r9, 0 ; zero out counter before use

  .outer_loop: ; iterates through buffer

    mov eax, dword[r11 + r9] ; move buffer[r9] into rax
    mov ebx, dword[r11 + r9 + 4] ; move buffer[r9 + 4] into rbx (+4 bc each 8 byte block holds two 4 byte words)

    mov r10, 12 ; run rounds in reverse to decrypt

    .inner_loop: ; iterates through rounds

      ; B = ((B - S[2i +1 ]) >>> A) ^ A
      sub ebx, dword[r8 + r10 * 8 + 4] ; undo modular addition (DECRYPTION STEP)
      mov ecx, eax ; need value to rotate by A
      ror ebx, cl ; undo rotate left by A (DECRYPTION STEP)
      xor ebx, eax ; undo xor (DECRYPTION STEP)

      ; A = ((A - S[2i]) >>> B) ^ B
      sub eax, dword[r8 + r10 * 8] ; undo modular addition (DECRYPTION STEP)
      mov ecx, ebx ; need value to rotate by B
      ror eax, cl ; undo rotate left by B (DECRYPTION STEP)
      xor eax, ebx ; undo xor (DECRYPTION STEP)

      sub r10, 1 ; decrement round counter
      cmp r10, 1 ; check if done
      jge .inner_loop ; not done, run again

    sub eax, dword[r8] ; undo outer loop add
    sub ebx, dword[r8 + 4] ; undo outer loop add

    mov dword[r11 + r9], eax ; write back to buffer
    mov dword[r11 + r9 + 4], ebx ; write back to buffer

    add r9, 8 ; increment buffer index counter
    cmp r9, rdx ; compare to size of buffer
    jl .outer_loop ; not finished, run again

  pop rbx
  ret