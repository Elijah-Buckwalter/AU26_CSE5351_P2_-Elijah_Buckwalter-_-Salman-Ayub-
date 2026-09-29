# OSU CSE5351 - PROGRAMMING ASSIGNMENT 2 - AU26 - ELIJAH BUCKWALTER AND SALMAN AYUB 

```markdown
## Bonus

The AES-128/192/256 bonus has been implemented.

The program supports:

- AES-128
- AES-192
- AES-256

You can select AES version by specifying with an additional command-line parameter (specified in the later section)
The original AES-128 command format specified in the assignment guidelines is still supported, as the program defaults to AES-128.

## Running the Program

### AES-128 default format

Encryption:

```bash
py AES.py e keyFile inputFile
```

Decryption:

```bash
py AES.py d keyFile inputFile.enc
```

### AES-128 with explicit key-size parameter

Encryption:

```bash
py AES.py e keyFile inputFile 128
```

Decryption:

```bash
py AES.py d keyFile inputFile.enc 128
```

### AES-192

Encryption:

```bash
py AES.py e keyFile inputFile 192
```

Decryption:

```bash
py AES.py d keyFile inputFile.enc 192
```

The AES-192 key file must contain 48 hexadecimal characters.

### AES-256

Encryption:

```bash
py AES.py e keyFile inputFile 256
```

Decryption:

```bash
py AES.py d keyFile inputFile.enc 256
```

The AES-256 key file must contain 64 hexadecimal characters.

## Output Files

For encryption, the program creates:

```text
inputFile.enc
```

For decryption, the program appends `.dec` to the input filename. For example:

```text
inputFile.enc.dec
```

## Input Format

The input file contains hexadecimal plaintext or ciphertext blocks.

Each line represents one 128-bit AES block and should contain 32 hexadecimal characters.

If a line contains fewer than 32 hexadecimal characters, zeros are appended to the right.

If a line contains more than 32 hexadecimal characters, only the first 32 characters are used.

Input is not case sensitive, all uppercase letters in the plaintext will become lowercase when encrypted and decrypted.
```