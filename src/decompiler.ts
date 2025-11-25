import { OPCODES } from './opcodes';
import { lookupSignatures } from './sourcify';

export class Decompiler {
  private bytecode: Uint8Array;

  constructor(bytecodeHex: string) {
    const cleanHex = bytecodeHex.startsWith('0x') ? bytecodeHex.slice(2) : bytecodeHex;
    if (cleanHex.length % 2 !== 0) {
      throw new Error('Invalid bytecode length');
    }
    this.bytecode = new Uint8Array(
      cleanHex.match(/.{1,2}/g)?.map((byte) => parseInt(byte, 16)) || []
    );
  }

  private findJumpdests(): Map<number, string> {
    const jumpdests = new Map<number, string>();
    let pc = 0;
    while (pc < this.bytecode.length) {
      const opcode = this.bytecode[pc];
      if (opcode === 0x5b) { // JUMPDEST
        jumpdests.set(pc, `jumpdest_0x${pc.toString(16)}`);
        pc++;
      } else if (opcode >= 0x60 && opcode <= 0x7f) { // PUSH instructions
        const size = opcode - 0x5f;
        pc += 1 + size;
      } else {
        pc++;
      }
    }
    return jumpdests;
  }

  public async decompile(): Promise<string> {
    let pc = 0;
    const lines: string[] = [];
    let currentLine: string[] = [];
    const jumpdests = this.findJumpdests();

    // First pass: collect potential function selectors and event hashes
    const potentialSelectors: string[] = [];
    const potentialEvents: string[] = [];

    let scanPc = 0;
    while (scanPc < this.bytecode.length) {
      const opcode = this.bytecode[scanPc];

      // PUSH4 (Function selector)
      if (opcode === 0x63) {
        const selector = this.bytecode.slice(scanPc + 1, scanPc + 5);
        if (selector.length === 4) {
          const selectorHex = Array.from(selector).map(b => b.toString(16).padStart(2, '0')).join('');
          potentialSelectors.push(selectorHex);
        }
        scanPc += 5;
        continue;
      }

      // PUSH32 (Event hash)
      if (opcode === 0x7f) {
        const hash = this.bytecode.slice(scanPc + 1, scanPc + 33);
        if (hash.length === 32) {
          const hashHex = Array.from(hash).map(b => b.toString(16).padStart(2, '0')).join('');
          potentialEvents.push(hashHex);
        }
        scanPc += 33;
        continue;
      }

      if (opcode >= 0x60 && opcode <= 0x7f) {
        scanPc += 1 + (opcode - 0x5f);
      } else {
        scanPc++;
      }
    }

    const { functions: signatureMap, events: eventMap } = await lookupSignatures(potentialSelectors, potentialEvents);

    const flushLine = () => {
      if (currentLine.length > 0) {
        lines.push(currentLine.join(' '));
        currentLine = [];
      }
    };

    while (pc < this.bytecode.length) {
      const opcode = this.bytecode[pc];

      // JUMPDEST (0x5b)
      if (opcode === 0x5b) {
        flushLine();
        const label = jumpdests.get(pc);
        if (label) {
          lines.push(`${label}:`);
        } else {
          lines.push('jumpdest:');
        }
        pc++;
        continue;
      }

      // Handle PUSH instructions (0x60 - 0x7f)
      if (opcode >= 0x60 && opcode <= 0x7f) {
        const size = opcode - 0x5f;
        const pushData = this.bytecode.slice(pc + 1, pc + 1 + size);

        let pushedValue = 0;
        let isSafeNumber = false;
        const hexStr = Array.from(pushData).map(b => b.toString(16).padStart(2, '0')).join('');

        // Ignore 0xffffffff for jump label matching (often used as sentinel)
        const isSentinel = hexStr.toLowerCase() === 'ffffffff';

        if (size <= 6 && !isSentinel) {
          pushedValue = parseInt(hexStr, 16);
          isSafeNumber = true;
        }

        // Check for function selector (4 bytes)
        if (size === 4 && signatureMap.has(hexStr)) {
          const sig = signatureMap.get(hexStr)!;
          const funcName = sig.split('(')[0];
          currentLine.push(`__FUNC_SIG(${funcName})`);
        }
        // Check for event hash (32 bytes)
        else if (size === 32 && eventMap.has(hexStr)) {
          const sig = eventMap.get(hexStr)!;
          const eventName = sig.split('(')[0];
          currentLine.push(`__EVENT_HASH(${eventName})`);
        }
        // Check for jump label
        else if (isSafeNumber && jumpdests.has(pushedValue)) {
          currentLine.push(jumpdests.get(pushedValue)!);
        } else {
          currentLine.push(`0x${hexStr}`);
        }

        pc += 1 + size;
      } else {
        const opInfo = OPCODES[opcode];
        if (opInfo) {
          currentLine.push(opInfo.name);
        } else {
          currentLine.push(`0x${opcode.toString(16).padStart(2, '0')}`);
        }
        pc++;
      }

      // Max 3 items per line constraint
      if (currentLine.length >= 3) {
        flushLine();
      } else if (this.isAction(opcode)) {
        flushLine();
      }
    }

    flushLine();

    return this.formatOutput(lines, signatureMap, eventMap);
  }

  private isAction(opcode: number): boolean {
    if (opcode === 0x00) return true; // stop
    if (opcode === 0xf3) return true; // return
    if (opcode === 0xfd) return true; // revert
    if (opcode === 0xfe) return true; // invalid
    if (opcode === 0xff) return true; // selfdestruct
    if (opcode === 0x56) return true; // jump
    if (opcode === 0x57) return true; // jumpi
    if (opcode === 0x55) return true; // sstore
    if (opcode === 0x5d) return true; // tstore
    if (opcode === 0x52) return true; // mstore
    if (opcode === 0x53) return true; // mstore8
    if (opcode >= 0xa0 && opcode <= 0xa4) return true; // log0 - log4
    if (opcode === 0xf0) return true; // create
    if (opcode === 0xf1) return true; // call
    if (opcode === 0xf2) return true; // callcode
    if (opcode === 0xf4) return true; // delegatecall
    if (opcode === 0xf5) return true; // create2
    if (opcode === 0xfa) return true; // staticcall
    return false;
  }

  private formatOutput(lines: string[], signatureMap: Map<string, string>, eventMap: Map<string, string>): string {
    const indentedBody = lines.map(line => {
      // Indent everything, including labels as requested ("same indentation like everywhere")
      // User said: "same indentation to jumpdests like everywhere".
      // Usually labels are dedented. But "like everywhere" implies consistency with code.
      // I will indent them.
      return `    ${line}`;
    }).join('\n');

    let header = '';

    // Invert the maps: signature -> list of original bytes
    const funcToSelectors = new Map<string, string[]>();
    signatureMap.forEach((sig, selector) => {
      if (!funcToSelectors.has(sig)) funcToSelectors.set(sig, []);
      funcToSelectors.get(sig)!.push(selector);
    });

    const eventToHashes = new Map<string, string[]>();
    eventMap.forEach((sig, hash) => {
      if (!eventToHashes.has(sig)) eventToHashes.set(sig, []);
      eventToHashes.get(sig)!.push(hash);
    });

    funcToSelectors.forEach((selectors, sig) => {
      // Add comment with original signature(s) before definition
      const comments = selectors.map(s => `/* 0x${s} */`).join(' ');
      header += `${comments}\n`;
      header += `#define function ${sig} payable returns ()\n`;
    });

    eventToHashes.forEach((hashes, sig) => {
      const comments = hashes.map(h => `/* 0x${h} */`).join(' ');
      header += `${comments}\n`;
      header += `#define event ${sig}\n`;
    });

    if (header) header += '\n';

    return `${header}#define macro MAIN() = takes (0) returns (0) {\n${indentedBody}\n}`;
  }
}
