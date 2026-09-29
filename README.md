## OSU CSE5351 - PROGRAMMING ASSIGNMENT 2 - AU26
Elijah Buckwalter and Salman Ayub


### BONUS

The AES-128/192/256 bonus has been implemented.

Supported key sizes:
AES-128
AES-192
AES-256

You can select the AES version with an additional command-line parameter.
The original AES-128 command format from the assignment is still supported. If no key-size parameter is given, the program defaults to AES-128.


### RUNNING THE PROGRAM

AES-128 default:
Encryption: py AES.py e keyFile inputFile
Decryption: py AES.py d keyFile inputFile.enc

AES-128 explicit:
Encryption: py AES.py e keyFile inputFile 128
Decryption: py AES.py d keyFile inputFile.enc 128

AES-192:
Encryption: py AES.py e keyFile inputFile 192
Decryption: py AES.py d keyFile inputFile.enc 192
(The AES-192 key file must contain 48 hexadecimal characters.)

AES-256:
Encryption: py AES.py e keyFile inputFile 256
Decryption: py AES.py d keyFile inputFile.enc 256
(The AES-256 key file must contain 64 hexadecimal characters.)


### OUTPUT FILES

Encryption creates: inputFile.enc
Decryption creates: inputFile.enc.dec


### INPUT/PLAINTEXT FORMAT

Each input line represents one 128-bit AES block and should contain 32 hexadecimal characters.
If a line has fewer than 32 hexadecimal characters, zeros are added to the right.
If a line has more than 32 hexadecimal characters, only the first 32 characters are used.
Uppercase and lowercase hexadecimal input are both supported.