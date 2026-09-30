import sys # this lib has nothing do with AES, just allows us to read command line arguments
import secrets # asked dr duong about this library, he said we can use it but only for generating random numbers for the CBC initialization vector, so we do not use it for anything else but that

SBOX = [
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16
]

INV_SBOX = [
    0x52, 0x09, 0x6a, 0xd5, 0x30, 0x36, 0xa5, 0x38, 0xbf, 0x40, 0xa3, 0x9e, 0x81, 0xf3, 0xd7, 0xfb,
    0x7c, 0xe3, 0x39, 0x82, 0x9b, 0x2f, 0xff, 0x87, 0x34, 0x8e, 0x43, 0x44, 0xc4, 0xde, 0xe9, 0xcb,
    0x54, 0x7b, 0x94, 0x32, 0xa6, 0xc2, 0x23, 0x3d, 0xee, 0x4c, 0x95, 0x0b, 0x42, 0xfa, 0xc3, 0x4e,
    0x08, 0x2e, 0xa1, 0x66, 0x28, 0xd9, 0x24, 0xb2, 0x76, 0x5b, 0xa2, 0x49, 0x6d, 0x8b, 0xd1, 0x25,
    0x72, 0xf8, 0xf6, 0x64, 0x86, 0x68, 0x98, 0x16, 0xd4, 0xa4, 0x5c, 0xcc, 0x5d, 0x65, 0xb6, 0x92,
    0x6c, 0x70, 0x48, 0x50, 0xfd, 0xed, 0xb9, 0xda, 0x5e, 0x15, 0x46, 0x57, 0xa7, 0x8d, 0x9d, 0x84,
    0x90, 0xd8, 0xab, 0x00, 0x8c, 0xbc, 0xd3, 0x0a, 0xf7, 0xe4, 0x58, 0x05, 0xb8, 0xb3, 0x45, 0x06,
    0xd0, 0x2c, 0x1e, 0x8f, 0xca, 0x3f, 0x0f, 0x02, 0xc1, 0xaf, 0xbd, 0x03, 0x01, 0x13, 0x8a, 0x6b,
    0x3a, 0x91, 0x11, 0x41, 0x4f, 0x67, 0xdc, 0xea, 0x97, 0xf2, 0xcf, 0xce, 0xf0, 0xb4, 0xe6, 0x73,
    0x96, 0xac, 0x74, 0x22, 0xe7, 0xad, 0x35, 0x85, 0xe2, 0xf9, 0x37, 0xe8, 0x1c, 0x75, 0xdf, 0x6e,
    0x47, 0xf1, 0x1a, 0x71, 0x1d, 0x29, 0xc5, 0x89, 0x6f, 0xb7, 0x62, 0x0e, 0xaa, 0x18, 0xbe, 0x1b,
    0xfc, 0x56, 0x3e, 0x4b, 0xc6, 0xd2, 0x79, 0x20, 0x9a, 0xdb, 0xc0, 0xfe, 0x78, 0xcd, 0x5a, 0xf4,
    0x1f, 0xdd, 0xa8, 0x33, 0x88, 0x07, 0xc7, 0x31, 0xb1, 0x12, 0x10, 0x59, 0x27, 0x80, 0xec, 0x5f,
    0x60, 0x51, 0x7f, 0xa9, 0x19, 0xb5, 0x4a, 0x0d, 0x2d, 0xe5, 0x7a, 0x9f, 0x93, 0xc9, 0x9c, 0xef,
    0xa0, 0xe0, 0x3b, 0x4d, 0xae, 0x2a, 0xf5, 0xb0, 0xc8, 0xeb, 0xbb, 0x3c, 0x83, 0x53, 0x99, 0x61,
    0x17, 0x2b, 0x04, 0x7e, 0xba, 0x77, 0xd6, 0x26, 0xe1, 0x69, 0x14, 0x63, 0x55, 0x21, 0x0c, 0x7d
]

RCON = [
    0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36
]

def sub_bytes(state):
    for i in range(4):
        for j in range(4):
            state[i][j] = SBOX[state[i][j]]
    return state

def inv_sub_bytes(state):
    for i in range(4):
        for j in range(4):
            state[i][j] = INV_SBOX[state[i][j]]
    return state

def shift_rows(state):
    for i in range(1, 4):
        state[i] = state[i][i:] + state[i][:i]
    return state

def inv_shift_rows(state):
    for i in range(1, 4):
        state[i] = state[i][-i:] + state[i][:-i]
    return state

def xtime(b):
    if b & 0x80:
        return ((b << 1) ^ 0x1b) & 0xff
    else:
        return (b << 1) & 0xff
 
def mix_single_column(column):
    a0, a1, a2, a3 = column
    c0 = xtime(a0) ^ (xtime(a1) ^ a1) ^ a2 ^ a3
    c1 = a0 ^ xtime(a1) ^ (xtime(a2) ^ a2) ^ a3
    c2 = a0 ^ a1 ^ xtime(a2) ^ (xtime(a3) ^ a3)
    c3 = (xtime(a0) ^ a0) ^ a1 ^ a2 ^ xtime(a3)
    return [c0, c1, c2, c3]

def mix_columns(state):
    for j in range(4):
        column = [state[i][j] for i in range(4)]
        mixed = mix_single_column(column)
        for i in range(4):
            state[i][j] = mixed[i]
    return state

def multiply(b, mult):
    res = 0
    for _ in range(8):
        if mult & 1:
            res ^= b
        b = xtime(b)
        mult >>= 1
    return res

def inv_mix_single_column(column):
    a0, a1, a2, a3 = column
    c0 = multiply(a0, 0x0e) ^ multiply(a1, 0x0b) ^ multiply(a2, 0x0d) ^ multiply(a3, 0x09)
    c1 = multiply(a0, 0x09) ^ multiply(a1, 0x0e) ^ multiply(a2, 0x0b) ^ multiply(a3, 0x0d)
    c2 = multiply(a0, 0x0d) ^ multiply(a1, 0x09) ^ multiply(a2, 0x0e) ^ multiply(a3, 0x0b)
    c3 = multiply(a0, 0x0b) ^ multiply(a1, 0x0d) ^ multiply(a2, 0x09) ^ multiply(a3, 0x0e)
    return [c0, c1, c2, c3]

def inv_mix_columns(state):
    for j in range(4):
        column = [state[i][j] for i in range(4)]
        mixed = inv_mix_single_column(column)
        for i in range(4):
            state[i][j] = mixed[i]
    return state

def add_round_key(state, round_key):
    for i in range(4):
        for j in range(4):
            state[i][j] ^= round_key[i][j]
    return state

def rot_word(word):
    return word[1:] + word[:1]

def sub_word(word):
    return [SBOX[b] for b in word]

def key_expansion(key, Nk, Nr):
    key_bytes = [int(key[i:i+2], 16) for i in range(0, 8 * Nk, 2)]
    words = [key_bytes[4*i : 4*i+4] for i in range(Nk)]
    total_words = 4 * (Nr + 1)

    for i in range(Nk, total_words):
        temp = list(words[i-1])
        if i % Nk == 0:
            temp = rot_word(temp)
            temp = sub_word(temp)
            temp[0] ^= RCON[(i // Nk) - 1]
        elif Nk > 6 and i % Nk == 4:
            temp = sub_word(temp)
        new_word = [words[i-Nk][j] ^ temp[j] for j in range(4)]
        words.append(new_word)

    round_keys = []
    for r in range(Nr + 1):
        rk = [[0] * 4 for _ in range(4)]
        for col in range(4):
            word = words[4*r + col]
            for row in range(4):
                rk[row][col] = word[row]
        round_keys.append(rk)
    return round_keys

def encrypt_block(block, round_keys, Nr):
    state = [row[:] for row in block]
    state = add_round_key(state, round_keys[0])
    for i in range(1, Nr):
        state = sub_bytes(state)
        state = shift_rows(state)
        state = mix_columns(state)
        state = add_round_key(state, round_keys[i])
    state = sub_bytes(state)
    state = shift_rows(state)
    state = add_round_key(state, round_keys[Nr])
    return state

def decrypt_block(block, round_keys, Nr):
    state = [row[:] for row in block]
    state = add_round_key(state, round_keys[Nr])
    state = inv_shift_rows(state)
    state = inv_sub_bytes(state)
    for i in range(Nr - 1, 0, -1):
        state = add_round_key(state, round_keys[i])
        state = inv_mix_columns(state)
        state = inv_shift_rows(state)
        state = inv_sub_bytes(state)
    state = add_round_key(state, round_keys[0]) 
    return state

def hex_to_state(hex_str):
    state = [[0] * 4 for _ in range(4)]
    for i in range(16):
        byte_val = int(hex_str[2*i:2*i+2], 16)
        row = i % 4
        col = i // 4
        state[row][col] = byte_val
    return state

def state_to_hex(state):
    hex_chars = []
    for col in range(4):
        for row in range(4):
            hex_chars.append(f"{state[row][col]:02x}")
    return "".join(hex_chars)

def xor_states(state1, state2):
    result = [[0] * 4 for _ in range(4)]
    for row in range(4):
        for col in range(4):
            result[row][col] = state1[row][col] ^ state2[row][col]
    return result

def process_file(option, key_file, input_file, key_size=128, mode='ecb'):
    if key_size == 128:
        Nk = 4
        Nr = 10
    elif key_size == 192:
        Nk = 6
        Nr = 12
    elif key_size == 256:
        Nk = 8
        Nr = 14
    else:
        raise ValueError("Invalid key size. Must be 128, 192, or 256.")

    with open(key_file, 'r') as kf:
        key_hex = kf.read().strip()

    # tiny debug addition i did for testing the bonus section since i keep forgetting to change the key file like a bafoon
    expected_length = key_size // 4
    if len(key_hex) != expected_length:
        raise ValueError(f"AES-{key_size} requires a key with {expected_length} hex characters.")

    round_keys = key_expansion(key_hex, Nk, Nr)
    output_file = input_file + (".enc" if option == 'e' else ".dec")

    with open(input_file, 'r') as inf, open(output_file, 'w') as outf:

        if mode == 'cbc':
            if option == 'e':
                iv_bytes = secrets.token_bytes(16)
                iv_hex = "".join(f"{b:02x}" for b in iv_bytes)
                previous_block = hex_to_state(iv_hex)
                outf.write(iv_hex + '\n')

            else:
                iv_hex = inf.readline().strip()
                previous_block = hex_to_state(iv_hex)

        for line in inf:
            line_hex = line.strip()
            if len(line_hex) < 32:
                line_hex = line_hex.ljust(32, '0')
            elif len(line_hex) > 32:
                line_hex = line_hex[:32]
            block = hex_to_state(line_hex)

            if mode == 'ecb':
                if option == 'e':
                    res_state = encrypt_block(block, round_keys, Nr)
                else:
                    res_state = decrypt_block(block, round_keys, Nr)
            elif mode == 'cbc':
                if option == 'e':
                    block = xor_states(block, previous_block)
                    res_state = encrypt_block(block, round_keys, Nr)
                    previous_block = [row[:] for row in res_state]
                else:
                    ciphertext_block = [row[:] for row in block]
                    res_state = decrypt_block(block, round_keys, Nr)
                    res_state = xor_states(res_state, previous_block)
                    previous_block = ciphertext_block
            else:
                raise ValueError("Invalid mode. Must be 'ecb' or 'cbc'.")

            res_hex = state_to_hex(res_state)
            outf.write(res_hex + '\n')

if __name__ == "__main__":
    if len(sys.argv) == 4:
        option = sys.argv[1]
        key_file = sys.argv[2]
        input_file = sys.argv[3]
        process_file(option, key_file, input_file)

    elif len(sys.argv) == 5:
        option = sys.argv[1]
        key_file = sys.argv[2]
        input_file = sys.argv[3]
        key_size = int(sys.argv[4])
        process_file(option, key_file, input_file, key_size)

    elif len(sys.argv) == 6:
        option = sys.argv[1]
        key_file = sys.argv[2]
        input_file = sys.argv[3]
        key_size = int(sys.argv[4])
        mode = sys.argv[5].lower()
        process_file(option, key_file, input_file, key_size, mode)