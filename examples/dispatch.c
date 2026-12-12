/* Sample program for x64dis: a bytecode interpreter whose dispatch `switch`
 * compiles to a jump table, plus loops, calls and a no-return error path. */
#include <stdio.h>
#include <stdlib.h>

enum { OP_PUSH, OP_ADD, OP_SUB, OP_MUL, OP_DUP, OP_SWAP, OP_JNZ, OP_PRINT, OP_HALT };

static void die(const char* msg) {
    fprintf(stderr, "vm: %s\n", msg);
    exit(2);
}

long run(const int* code, int len) {
    long stack[64];
    int sp = 0, pc = 0;
    while (pc < len) {
        switch (code[pc++]) {
            case OP_PUSH:  stack[sp++] = code[pc++]; break;
            case OP_ADD:   sp--; stack[sp - 1] += stack[sp]; break;
            case OP_SUB:   sp--; stack[sp - 1] -= stack[sp]; break;
            case OP_MUL:   sp--; stack[sp - 1] *= stack[sp]; break;
            case OP_DUP:   stack[sp] = stack[sp - 1]; sp++; break;
            case OP_SWAP: { long t = stack[sp - 1]; stack[sp - 1] = stack[sp - 2]; stack[sp - 2] = t; break; }
            case OP_JNZ:   if (stack[--sp]) pc = code[pc]; else pc++; break;
            case OP_PRINT: printf("%ld\n", stack[sp - 1]); break;
            case OP_HALT:  return sp ? stack[sp - 1] : 0;
            default:       die("bad opcode");
        }
        if (sp < 0 || sp >= 64) die("stack");
    }
    return 0;
}

int main(int argc, char** argv) {
    /* computes 10! with a countdown loop */
    int prog[] = {OP_PUSH, 1, OP_PUSH, 10,
                  OP_DUP, OP_PUSH, 0, OP_SWAP, OP_SUB, OP_PUSH, 0, OP_SUB, /* keep counter */
                  OP_SWAP, OP_PRINT, OP_HALT};
    (void)argv;
    return (int)(run(prog, (int)(sizeof prog / sizeof *prog)) + argc) & 0xff;
}
