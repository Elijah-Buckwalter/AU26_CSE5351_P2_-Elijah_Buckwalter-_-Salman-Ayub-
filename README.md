## OSU CSE5351 - PROGRAMMING ASSIGNMENT 2 - AU26
Elijah Buckwalter and Salman Ayub


### BONUS

Both bonus features have been implemented.  

AES key sizes:  
AES-128  
AES-192  
AES-256  

Block cipher modes:  
ECB  
CBC  

You can select the AES version and ECB/CBC with an additional command-line parameter (specified in "running the program" section).  

The program defaults to AES-128 and ECB if no additonal parameters are used, so the original AES-128 command from the assignment is still supported.  

CBC mode requires the key size parameter to also be specified. CBC uses a random initialization vector which is attached as the first line of the encrypted file (block 0 / c0).  


### RUNNING THE PROGRAM

Replace "keyFileName" and "inputFileName" with your respective files' actual names.  

AES-128 default ECB:  
Encryption: py AES.py e keyFileName inputFileName  
Decryption: py AES.py d keyFileName inputFileName.enc  

AES-128 explicit ECB:  
Encryption: py AES.py e keyFileName inputFileName 128  
Decryption: py AES.py d keyFileName inputFileName.enc 128  

AES-192 ECB:  
Encryption: py AES.py e keyFileName inputFileName 192  
Decryption: py AES.py d keyFileName inputFileName.enc 192  

AES-256 ECB:  
Encryption: py AES.py e keyFileName inputFileName 256  
Decryption: py AES.py d keyFileName inputFileName.enc 256  

CBC mode:  
Encryption: py AES.py e keyFileName inputFileName [key-size] cbc  
Decryption: py AES.py d keyFileName inputFileName.enc [key-size] cbc  
[key-size] MUST be specified as 128, 192, or 256.  
You CANNOT use CBC mode without specifying the key size, as the program expects that argument to be filled.  


### OUTPUT FILES

Encryption creates: inputFileName.enc  
Decryption creates: inputFileName.enc.dec  


### INPUT/PLAINTEXT FORMAT

Each input line represents one 128-bit AES block and should contain 32 hexadecimal characters.  
If a line has fewer than 32 hexadecimal characters, zeros are added to the right.  
If a line has more than 32 hexadecimal characters, only the first 32 characters are used.  
Uppercase and lowercase hexadecimal input are both supported.  